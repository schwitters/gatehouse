#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>

#include "crow.h"
#include "infra/session_repo.h"

namespace gatehouse::app {

struct ServerContext;

// Values of SessionRow::mfa_state.
inline constexpr int kMfaNone = 0;      // not an administrator, or not required
inline constexpr int kMfaPending = 1;   // password correct, code still missing
inline constexpr int kMfaVerified = 2;

// Cookie for all paths of the host: nginx asks Gatehouse with it before it lets
// a request through to other services. It gives no access to the portal.
inline constexpr const char* kSecondFactorCookie = "gh_2fa";
// Where to go after the check, set by /mfa?next=...
inline constexpr const char* kNextCookie = "gh_next";
inline constexpr std::int64_t kSecondFactorTtlSeconds = 8 * 60 * 60;

// nginx asks for every request; this spares LDAP most of the questions.
struct AdminCache {
  static constexpr std::int64_t kTtlSeconds = 30;
  static constexpr std::size_t kMaxEntries = 1000;
  std::mutex mu;
  std::unordered_map<std::string, std::pair<bool, std::int64_t>> entries;
};

// The administrator whose second factor this browser has shown, or empty.
std::string SecondFactorUid(ServerContext& ctx, const crow::request& req);

// State of a new portal session, right after the password was accepted.
int InitialMfaState(ServerContext& ctx, const crow::request& req,
                    const std::string& uid);

// Whether the session may use the administration. Replaces IsAdminUid there.
bool AdminAllowed(ServerContext& ctx, const infra::SessionRow& session);

// Where a login leads: to the code, back to where it started, or the portal.
std::string AfterLogin(ServerContext& ctx, const crow::request& req,
                       int mfa_state);

// Ends the portal session and the second factor of the browser.
crow::response SignOut(ServerContext& ctx, const crow::request& req);

// Forgets the browser's second factor.
void ClearSecondFactor(ServerContext& ctx, const crow::request& req,
                       crow::response& res);

}  // namespace gatehouse::app
