#include "infra/second_factor_repo.h"

#include <sqlite3.h>

#include <utility>

#include "infra/sqlite_transaction.h"

namespace gatehouse::infra {
namespace {

using Blob = std::vector<std::uint8_t>;

class Statement final {
 public:
  Statement(SqliteDb& db, const char* sql) : db_(db.handle()) {
    if (db_ != nullptr) rc_ = sqlite3_prepare_v2(db_, sql, -1, &stmt_, nullptr);
  }
  ~Statement() { sqlite3_finalize(stmt_); }
  Statement(const Statement&) = delete;
  Statement& operator=(const Statement&) = delete;

  Statement& Bind(const std::string& value) {
    return Check(sqlite3_bind_text(stmt_, ++index_, value.c_str(), -1,
                                   SQLITE_TRANSIENT));
  }
  Statement& Bind(const Blob& value) {
    return Check(sqlite3_bind_blob(stmt_, ++index_, value.data(),
                                   static_cast<int>(value.size()),
                                   SQLITE_TRANSIENT));
  }
  Statement& Bind(std::int64_t value) {
    return Check(sqlite3_bind_int64(stmt_, ++index_, value));
  }

  // True if there is a row.
  bool Step() {
    if (rc_ == SQLITE_OK || rc_ == SQLITE_ROW) rc_ = sqlite3_step(stmt_);
    return rc_ == SQLITE_ROW;
  }
  [[nodiscard]] bool failed() const {
    return rc_ != SQLITE_OK && rc_ != SQLITE_ROW && rc_ != SQLITE_DONE;
  }
  [[nodiscard]] core::Status Error() const {
    return core::Status::Error(
        core::StatusCode::kInternal,
        std::string("second factor: ") +
            (db_ != nullptr ? sqlite3_errmsg(db_) : "DB not open"));
  }
  [[nodiscard]] int Changes() const { return sqlite3_changes(db_); }
  [[nodiscard]] std::int64_t Int(int column) const {
    return sqlite3_column_int64(stmt_, column);
  }
  [[nodiscard]] std::string Text(int column) const {
    const auto* text = sqlite3_column_text(stmt_, column);
    return text != nullptr ? reinterpret_cast<const char*>(text) : "";
  }
  [[nodiscard]] Blob Bytes(int column) const {
    const auto* data =
        static_cast<const std::uint8_t*>(sqlite3_column_blob(stmt_, column));
    const int size = sqlite3_column_bytes(stmt_, column);
    return data != nullptr ? Blob(data, data + size) : Blob{};
  }

 private:
  Statement& Check(int rc) {
    if (rc_ == SQLITE_OK) rc_ = rc;
    return *this;
  }
  sqlite3* db_;
  sqlite3_stmt* stmt_{nullptr};
  int rc_{SQLITE_ERROR};
  int index_{0};
};

core::Result<void> Run(Statement& statement) {
  statement.Step();
  return statement.failed() ? core::Result<void>::Err(statement.Error())
                            : core::Result<void>::Ok();
}

core::Result<bool> RunChanged(Statement& statement) {
  statement.Step();
  return statement.failed() ? core::Result<bool>::Err(statement.Error())
                            : core::Result<bool>::Ok(statement.Changes() > 0);
}

}  // namespace

core::Result<std::optional<TotpRow>> SecondFactorRepo::Get(
    const std::string& uid) {
  using Out = core::Result<std::optional<TotpRow>>;
  Statement select(
      db_, "SELECT nonce, secret_enc, last_step FROM admin_totp WHERE uid=?");
  if (!select.Bind(uid).Step())
    return select.failed() ? Out::Err(select.Error()) : Out::Ok(std::nullopt);
  return Out::Ok(TotpRow{select.Bytes(0), select.Bytes(1), select.Int(2)});
}

core::Result<void> SecondFactorRepo::Enroll(
    const std::string& uid, const TotpRow& row, std::int64_t now,
    const std::vector<Blob>& recovery_hashes) {
  SqliteTransaction transaction(db_);
  if (auto begun = transaction.Begin(); !begun.ok()) return begun;
  for (const char* sql : {"DELETE FROM second_factor_session WHERE uid=?",
                          "DELETE FROM admin_recovery_code WHERE uid=?",
                          "DELETE FROM admin_totp WHERE uid=?"}) {
    Statement remove(db_, sql);
    if (auto done = Run(remove.Bind(uid)); !done.ok()) return done;
  }
  Statement insert(db_,
                   "INSERT INTO admin_totp(uid, nonce, secret_enc, last_step, "
                   "created_at) VALUES (?,?,?,?,?)");
  insert.Bind(uid).Bind(row.nonce).Bind(row.secret_enc).Bind(row.last_step);
  if (auto done = Run(insert.Bind(now)); !done.ok()) return done;
  for (const auto& hash : recovery_hashes) {
    Statement code(
        db_, "INSERT INTO admin_recovery_code(uid, code_hash) VALUES (?,?)");
    if (auto done = Run(code.Bind(uid).Bind(hash)); !done.ok()) return done;
  }
  return transaction.Commit();
}

core::Result<bool> SecondFactorRepo::Reset(const std::string& uid) {
  using Out = core::Result<bool>;
  SqliteTransaction transaction(db_);
  if (auto begun = transaction.Begin(); !begun.ok())
    return Out::Err(begun.status());
  for (const char* sql : {"DELETE FROM second_factor_session WHERE uid=?",
                          "DELETE FROM admin_recovery_code WHERE uid=?"}) {
    Statement remove(db_, sql);
    if (auto done = Run(remove.Bind(uid)); !done.ok())
      return Out::Err(done.status());
  }
  Statement remove(db_, "DELETE FROM admin_totp WHERE uid=?");
  auto removed = RunChanged(remove.Bind(uid));
  if (!removed.ok()) return removed;
  // Portal sessions that had passed the check have to pass it again.
  Statement sessions(db_, "DELETE FROM auth_session WHERE uid=?");
  if (auto done = Run(sessions.Bind(uid)); !done.ok())
    return Out::Err(done.status());
  if (auto done = transaction.Commit(); !done.ok())
    return Out::Err(done.status());
  return removed;
}

core::Result<bool> SecondFactorRepo::BeginAttempt(const std::string& uid,
                                                  std::int64_t now) {
  Statement update(
      db_,
      "UPDATE admin_totp SET "
      "locked_until = CASE WHEN failures + 1 >= ? THEN ? ELSE 0 END, "
      "failures = CASE WHEN failures + 1 >= ? THEN 0 ELSE failures + 1 END "
      "WHERE uid = ? AND locked_until <= ?");
  update.Bind(std::int64_t{kMaxFailures}).Bind(now + kLockSeconds);
  update.Bind(std::int64_t{kMaxFailures}).Bind(uid).Bind(now);
  return RunChanged(update);
}

core::Result<bool> SecondFactorRepo::AcceptStep(const std::string& uid,
                                                std::int64_t step) {
  Statement update(db_,
                   "UPDATE admin_totp SET last_step=?, failures=0, "
                   "locked_until=0 WHERE uid=? AND last_step<?");
  return RunChanged(update.Bind(step).Bind(uid).Bind(step));
}

core::Result<bool> SecondFactorRepo::UseRecoveryCode(const std::string& uid,
                                                     const Blob& hash) {
  Statement remove(
      db_, "DELETE FROM admin_recovery_code WHERE uid=? AND code_hash=?");
  auto used = RunChanged(remove.Bind(uid).Bind(hash));
  if (!used.ok() || !used.value()) return used;
  Statement clear(
      db_, "UPDATE admin_totp SET failures=0, locked_until=0 WHERE uid=?");
  if (auto done = Run(clear.Bind(uid)); !done.ok())
    return core::Result<bool>::Err(done.status());
  return used;
}

core::Result<std::int64_t> SecondFactorRepo::CountRecoveryCodes(
    const std::string& uid) {
  Statement count(db_, "SELECT COUNT(*) FROM admin_recovery_code WHERE uid=?");
  if (!count.Bind(uid).Step())
    return core::Result<std::int64_t>::Err(count.Error());
  return core::Result<std::int64_t>::Ok(count.Int(0));
}

core::Result<void> SecondFactorRepo::InsertSession(const Blob& token_hash,
                                                   const std::string& uid,
                                                   std::int64_t expires_at) {
  Statement insert(db_,
                   "INSERT INTO second_factor_session(token_hash, uid, "
                   "expires_at) VALUES (?,?,?)");
  return Run(insert.Bind(token_hash).Bind(uid).Bind(expires_at));
}

core::Result<std::string> SecondFactorRepo::SessionUid(const Blob& token_hash,
                                                       std::int64_t now) {
  using Out = core::Result<std::string>;
  Statement select(db_,
                   "SELECT uid FROM second_factor_session "
                   "WHERE token_hash=? AND expires_at>?");
  if (!select.Bind(token_hash).Bind(now).Step())
    return select.failed() ? Out::Err(select.Error()) : Out::Ok("");
  return Out::Ok(select.Text(0));
}

core::Result<void> SecondFactorRepo::DeleteSession(const Blob& token_hash) {
  Statement remove(db_, "DELETE FROM second_factor_session WHERE token_hash=?");
  return Run(remove.Bind(token_hash));
}

core::Result<void> SecondFactorRepo::DeleteExpired(std::int64_t now) {
  Statement remove(db_, "DELETE FROM second_factor_session WHERE expires_at<=?");
  return Run(remove.Bind(now));
}

}  // namespace gatehouse::infra
