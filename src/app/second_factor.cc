#include "app/second_factor.h"

#include <qrencode.h>

#include <array>
#include <cctype>
#include <cstdio>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "app/http_utils.h"
#include "app/routes.h"
#include "app/server_context.h"
#include "core/crypto_aead.h"
#include "core/hex.h"
#include "core/random.h"
#include "core/sha256.h"
#include "core/time.h"
#include "core/totp.h"
#include "core/url.h"
#include "infra/logging.h"

namespace gatehouse::app {
namespace {

using Bytes = std::vector<std::uint8_t>;

constexpr std::size_t kRecoveryCodes = 10;

Bytes ToBytes(const std::string& text) { return {text.begin(), text.end()}; }

// Only paths on this host, and nothing that could leave a header or attribute.
std::string SafeNext(const std::string& next) {
  if (next.size() < 2 || next.size() > 200 || next[0] != '/' || next[1] == '/')
    return {};
  for (const char c : next)
    if (std::isalnum(static_cast<unsigned char>(c)) == 0 &&
        std::string_view("/_-.?=&").find(c) == std::string_view::npos)
      return {};
  return next;
}

std::string CookiePath(const ServerContext& ctx) {
  return ctx.cfg.base_uri.empty() ? "/" : ctx.cfg.base_uri + "/";
}

void SetNext(const ServerContext& ctx, crow::response& res,
             const std::string& next) {
  res.add_header("Set-Cookie",
                 std::string(kNextCookie) + "=" + next + "; Path=" +
                     CookiePath(ctx) + "; Max-Age=" +
                     (next.empty() ? "0" : "600") + "; HttpOnly; SameSite=Lax" +
                     (ctx.cfg.secure_cookies ? "; Secure" : ""));
}

bool IsAdminCached(ServerContext& ctx, const std::string& uid) {
  const std::int64_t now = core::UnixNow();
  {
    std::lock_guard lock(ctx.admin_cache.mu);
    const auto it = ctx.admin_cache.entries.find(uid);
    if (it != ctx.admin_cache.entries.end() && it->second.second > now)
      return it->second.first;
  }
  const bool admin = IsAdminUid(ctx, uid);
  std::lock_guard lock(ctx.admin_cache.mu);
  if (ctx.admin_cache.entries.size() >= AdminCache::kMaxEntries)
    ctx.admin_cache.entries.clear();
  ctx.admin_cache.entries[uid] = {admin, now + AdminCache::kTtlSeconds};
  return admin;
}

std::string Page(const ServerContext& ctx, const std::string& title,
                 const std::string& content) {
  return "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
         "<meta name=\"viewport\" content=\"width=device-width, "
         "initial-scale=1\"><title>" +
         title + " - " + HtmlEscape(ctx.cfg.instance_title) +
         "</title><style>body{font-family:system-ui,Segoe UI,Roboto,Helvetica,"
         "Arial,sans-serif;margin:40px;max-width:540px;background:#f9f9f9;"
         "color:#222}.card{background:#fff;padding:24px;border-radius:12px;"
         "box-shadow:0 2px 8px rgba(0,0,0,0.05);margin-bottom:24px}"
         "input{width:100%;padding:10px;margin-top:6px;border:1px solid #ccc;"
         "border-radius:6px;box-sizing:border-box;font-size:1.2em}"
         "button{margin-top:16px;padding:10px 16px;border:none;border-radius:"
         "6px;background:#0b57d0;color:#fff;font-weight:600;cursor:pointer}"
         "a{color:#0b57d0}.err{color:#b00020;background:#fce8e6;padding:12px;"
         "border-radius:8px;margin-bottom:16px}code{background:#eee;padding:"
         "2px 6px;border-radius:4px;word-break:break-all}pre{font-size:1.1em;"
         "line-height:1.6}.qr{width:220px;height:220px;display:block;margin:"
         "16px 0}</style></head><body><h1>" +
         title + "</h1>" + content + "</body></html>";
}

std::string ErrorBlock(const std::string& error) {
  return error.empty() ? ""
                       : "<div class=\"err\">" + HtmlEscape(error) + "</div>";
}

std::string LogoutForm(const ServerContext& ctx,
                       const infra::SessionRow& session) {
  return "<form method=\"post\" action=\"" + ctx.cfg.base_uri +
         "/auth/logout\"><input type=\"hidden\" name=\"_csrf\" value=\"" +
         session.csrf_secret_hex + "\"><button>Sign out</button></form>";
}

std::string CodePage(const ServerContext& ctx, const infra::SessionRow& session,
                     const std::string& error) {
  return Page(
      ctx, "Second factor",
      "<div class=\"card\">" + ErrorBlock(error) + "<p>Signed in as <b>" +
          HtmlEscape(session.uid) +
          "</b>. Administrators also need the code from their authenticator "
          "app.</p><form method=\"post\" action=\"" +
          ctx.cfg.base_uri +
          "/mfa\"><input type=\"hidden\" name=\"_csrf\" value=\"" +
          session.csrf_secret_hex +
          "\"><label>Code, or a recovery code<input name=\"code\" "
          "autocomplete=\"one-time-code\" autofocus required "
          "maxlength=\"20\"></label><button type=\"submit\">Continue</button>"
          "</form></div>" +
          LogoutForm(ctx, session));
}

// The shown name of the account in the authenticator app.
std::string Issuer(const ServerContext& ctx) {
  std::string host = ctx.cfg.public_base_url;
  if (const auto scheme = host.find("://"); scheme != std::string::npos)
    host.erase(0, scheme + 3);
  host.resize(std::min(host.find_first_of(":/"), host.size()));
  return host;
}

std::string UrlEncode(const std::string& text) {
  std::string out;
  for (const char c : text) {
    const auto byte = static_cast<unsigned char>(c);
    if (std::isalnum(byte) != 0 || c == '-' || c == '.' || c == '_') {
      out += c;
    } else {
      std::array<char, 4> hex{};
      std::snprintf(hex.data(), hex.size(), "%%%02X", unsigned{byte});
      out += hex.data();
    }
  }
  return out;
}

std::string QrSvg(const std::string& text) {
  const std::unique_ptr<QRcode, decltype(&QRcode_free)> code(
      QRcode_encodeString(text.c_str(), 0, QR_ECLEVEL_M, QR_MODE_8, 1),
      &QRcode_free);
  if (!code) return "";
  const int width = code->width;
  std::string path;
  for (int y = 0; y < width; ++y)
    for (int x = 0; x < width; ++x)
      if ((code->data[y * width + x] & 1) != 0)
        path += "M" + std::to_string(x + 4) + " " + std::to_string(y + 4) +
                "h1v1h-1z";
  const std::string size = std::to_string(width + 8);
  return "<svg class=\"qr\" viewBox=\"0 0 " + size + " " + size +
         "\" shape-rendering=\"crispEdges\"><rect width=\"100%\" "
         "height=\"100%\" fill=\"#fff\"/><path d=\"" +
         path + "\"/></svg>";
}

// AES-GCM with the master key; the nonce comes first.
std::optional<Bytes> Seal(const ServerContext& ctx, const std::string& purpose,
                          const Bytes& secret) {
  auto nonce = core::RandomBytes(12);
  if (!nonce.ok()) return std::nullopt;
  auto sealed =
      core::Aes256GcmEncrypt(ctx.master_key, nonce.value(), purpose, secret);
  if (!sealed.ok()) return std::nullopt;
  Bytes out = nonce.value();
  out.insert(out.end(), sealed.value().begin(), sealed.value().end());
  return out;
}

std::optional<Bytes> Unseal(const ServerContext& ctx,
                            const std::string& purpose, const Bytes& sealed) {
  if (sealed.size() < 12) return std::nullopt;
  const Bytes nonce(sealed.begin(), sealed.begin() + 12);
  const Bytes rest(sealed.begin() + 12, sealed.end());
  auto secret = core::Aes256GcmDecrypt(ctx.master_key, nonce, purpose, rest);
  if (!secret.ok()) return std::nullopt;
  return std::move(secret.value());
}

std::string StoragePurpose(const std::string& uid) { return "totp|" + uid; }
std::string SetupPurpose(const infra::SessionRow& session) {
  return "totp-setup|" + session.uid + "|" + session.sid;
}

// Letters and digits in upper case: people type spaces and dashes.
std::string NormalCode(const std::string& text) {
  std::string out;
  for (const char c : text)
    if (std::isalnum(static_cast<unsigned char>(c)) != 0)
      out += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
  return out;
}

core::Result<Bytes> RecoveryHash(const ServerContext& ctx,
                                 const std::string& uid,
                                 const std::string& code) {
  return core::HmacSha256(ctx.master_key, ToBytes("recovery|" + uid + "|" + code));
}

// Marks browser and session as verified.
bool Grant(ServerContext& ctx, const infra::SessionRow& session,
           crow::response& res) {
  auto token = core::RandomBytes(32);
  if (!token.ok()) return false;
  const std::string text = core::HexEncode(token.value());
  auto hash = core::Sha256(ToBytes(text));
  if (!hash.ok()) return false;
  const std::int64_t expires = core::UnixNow() + kSecondFactorTtlSeconds;
  if (!ctx.second_factor.InsertSession(hash.value(), session.uid, expires).ok() ||
      !ctx.sessions.SetMfaState(session.sid, kMfaVerified).ok())
    return false;
  res.add_header("Set-Cookie",
                 std::string(kSecondFactorCookie) + "=" + text +
                     "; Path=/; Max-Age=" +
                     std::to_string(kSecondFactorTtlSeconds) +
                     "; HttpOnly; SameSite=Lax" +
                     (ctx.cfg.secure_cookies ? "; Secure" : ""));
  return true;
}

std::string NextOrPortal(const ServerContext& ctx, const crow::request& req) {
  const std::string next = SafeNext(CookieValueFromHeader(req, kNextCookie));
  return next.empty() ? ctx.cfg.base_uri + "/portal" : next;
}

crow::response SetupPage(const ServerContext& ctx,
                         const infra::SessionRow& session, const Bytes& secret,
                         const std::string& error) {
  const auto sealed = Seal(ctx, SetupPurpose(session), secret);
  if (!sealed) return HtmlPage(500, "<h1>Internal error</h1>");
  const std::string text = core::Base32Encode(secret);
  const std::string issuer = UrlEncode(Issuer(ctx));
  const std::string uri = "otpauth://totp/" + issuer + ":" +
                          UrlEncode(session.uid) + "?secret=" + text +
                          "&issuer=" + issuer;
  auto res = HtmlPage(
      200,
      Page(ctx, "Set up the second factor",
           "<div class=\"card\">" + ErrorBlock(error) + "<p>Account <b>" +
               HtmlEscape(session.uid) +
               "</b>: scan this with an authenticator app, then enter the code "
               "it shows.</p>" +
               QrSvg(uri) + "<p>Or type the key: <code>" + text +
               "</code></p><form method=\"post\" action=\"" + ctx.cfg.base_uri +
               "/mfa/setup\"><input type=\"hidden\" name=\"_csrf\" value=\"" +
               session.csrf_secret_hex +
               "\"><input type=\"hidden\" name=\"setup\" value=\"" +
               core::HexEncode(*sealed) +
               "\"><label>Code<input name=\"code\" inputmode=\"numeric\" "
               "autocomplete=\"one-time-code\" autofocus required "
               "maxlength=\"10\"></label><button type=\"submit\">Turn on"
               "</button></form></div>" +
               LogoutForm(ctx, session)));
  res.set_header("Cache-Control", "no-store");
  return res;
}

crow::response FinishSetup(ServerContext& ctx, const crow::request& req,
                           const infra::SessionRow& session) {
  const auto sealed =
      core::HexDecode(core::FormGet(req.body, "setup").value_or(""));
  const auto secret =
      sealed.ok() ? Unseal(ctx, SetupPurpose(session), sealed.value())
                  : std::nullopt;
  if (!secret) return RedirectTo(ctx.cfg.base_uri + "/mfa/setup");
  const std::string code =
      NormalCode(core::FormGet(req.body, "code").value_or(""));
  const std::int64_t now = core::UnixNow();
  const auto step = core::MatchTotp(*secret, code, now, 0);
  if (!step)
    return SetupPage(ctx, session, *secret,
                     "This code is wrong. Is the clock of the phone right?");

  std::string shown;
  std::vector<Bytes> hashes;
  for (std::size_t i = 0; i < kRecoveryCodes; ++i) {
    auto random = core::RandomBytes(10);  // 16 characters
    if (!random.ok()) return HtmlPage(500, "<h1>Internal error</h1>");
    const std::string recovery = core::Base32Encode(random.value());
    auto hash = RecoveryHash(ctx, session.uid, recovery);
    if (!hash.ok()) return HtmlPage(500, "<h1>Internal error</h1>");
    hashes.push_back(std::move(hash.value()));
    for (std::size_t part = 0; part < recovery.size(); part += 4)
      shown += (part > 0 ? "-" : "") + recovery.substr(part, 4);
    shown += "\n";
  }
  const auto stored = Seal(ctx, StoragePurpose(session.uid), *secret);
  if (!stored) return HtmlPage(500, "<h1>Internal error</h1>");
  infra::TotpRow row;
  row.nonce.assign(stored->begin(), stored->begin() + 12);
  row.secret_enc.assign(stored->begin() + 12, stored->end());
  row.last_step = *step;
  crow::response res = HtmlPage(
      200, Page(ctx, "Second factor is on",
                "<div class=\"card\"><p>Keep these recovery codes, for example "
                "in a password manager. Each works once if the phone is lost. "
                "They are not shown again.</p><pre>" +
                    shown + "</pre><a href=\"" +
                    HtmlEscape(NextOrPortal(ctx, req)) +
                    "\">I have saved them, continue</a></div>"));
  if (!ctx.second_factor.Enroll(session.uid, row, now, hashes).ok() ||
      !Grant(ctx, session, res)) {
    infra::LogOperationFailure("second factor setup");
    return HtmlPage(503, "<h1>The second factor could not be stored</h1>");
  }
  std::fprintf(stderr, "[gatehouse][2fa] set up uid='%s'\n",
               SanitizeForLog(session.uid).c_str());
  res.set_header("Cache-Control", "no-store");
  SetNext(ctx, res, "");
  return res;
}

crow::response CheckCode(ServerContext& ctx, const crow::request& req,
                         const infra::SessionRow& session,
                         const infra::TotpRow& row) {
  const std::int64_t now = core::UnixNow();
  const auto allowed = ctx.second_factor.BeginAttempt(session.uid, now);
  if (!allowed.ok()) return HtmlPage(503, "<h1>Database unavailable</h1>");
  if (!allowed.value())
    return HtmlPage(429, CodePage(ctx, session,
                                  "Too many wrong codes. Try again in 15 "
                                  "minutes."));
  const std::string code =
      NormalCode(core::FormGet(req.body, "code").value_or(""));
  bool accepted = false;
  const char* kind = "code";
  if (code.size() == 6) {
    Bytes sealed = row.nonce;
    sealed.insert(sealed.end(), row.secret_enc.begin(), row.secret_enc.end());
    const auto secret = Unseal(ctx, StoragePurpose(session.uid), sealed);
    if (!secret) {
      infra::LogOperationFailure("second factor decryption");
      return HtmlPage(500, "<h1>Internal error</h1>");
    }
    if (const auto step = core::MatchTotp(*secret, code, now, row.last_step)) {
      const auto used = ctx.second_factor.AcceptStep(session.uid, *step);
      accepted = used.ok() && used.value();
    }
  } else if (!code.empty()) {
    kind = "recovery code";
    const auto hash = RecoveryHash(ctx, session.uid, code);
    if (hash.ok()) {
      const auto used =
          ctx.second_factor.UseRecoveryCode(session.uid, hash.value());
      accepted = used.ok() && used.value();
    }
  }
  std::fprintf(stderr, "[gatehouse][2fa] %s uid='%s' (%s)\n",
               accepted ? "ok" : "failed", SanitizeForLog(session.uid).c_str(),
               kind);
  if (!accepted)
    return HtmlPage(401, CodePage(ctx, session,
                                  "This code is wrong or was already used."));
  crow::response res = RedirectTo(NextOrPortal(ctx, req));
  if (!Grant(ctx, session, res))
    return HtmlPage(503, "<h1>Database unavailable</h1>");
  SetNext(ctx, res, "");
  return res;
}

}  // namespace

std::string SecondFactorUid(ServerContext& ctx, const crow::request& req) {
  const std::string token = CookieValueFromHeader(req, kSecondFactorCookie);
  if (token.empty()) return "";
  const auto hash = core::Sha256(ToBytes(token));
  if (!hash.ok()) return "";
  const auto uid = ctx.second_factor.SessionUid(hash.value(), core::UnixNow());
  if (!uid.ok() || uid.value().empty() || !IsAdminCached(ctx, uid.value()))
    return "";
  return uid.value();
}

int InitialMfaState(ServerContext& ctx, const crow::request& req,
                    const std::string& uid) {
  if (!ctx.cfg.admin_second_factor || !IsAdminUid(ctx, uid)) return kMfaNone;
  return SecondFactorUid(ctx, req) == uid ? kMfaVerified : kMfaPending;
}

bool AdminAllowed(ServerContext& ctx, const infra::SessionRow& session) {
  if (ctx.cfg.admin_second_factor && session.mfa_state != kMfaVerified)
    return false;
  return IsAdminUid(ctx, session.uid);
}

std::string AfterLogin(ServerContext& ctx, const crow::request& req,
                       int mfa_state) {
  const bool to_code =
      mfa_state == kMfaPending ||
      !SafeNext(CookieValueFromHeader(req, kNextCookie)).empty();
  return ctx.cfg.base_uri + (to_code ? "/mfa" : "/portal");
}

void ClearSecondFactor(ServerContext& ctx, const crow::request& req,
                       crow::response& res) {
  const std::string token = CookieValueFromHeader(req, kSecondFactorCookie);
  if (token.empty()) return;
  const auto hash = core::Sha256(ToBytes(token));
  if (!hash.ok() || !ctx.second_factor.DeleteSession(hash.value()).ok())
    infra::LogOperationFailure("second factor logout");
  res.add_header("Set-Cookie", std::string(kSecondFactorCookie) +
                                   "=deleted; Path=/; Max-Age=0; HttpOnly; "
                                   "SameSite=Lax");
}

crow::response SignOut(ServerContext& ctx, const crow::request& req) {
  const std::string sid =
      CookieValueFromHeader(req, ctx.cfg.session_cookie_name);
  if (!sid.empty() && !ctx.sessions.DeleteBySid(sid).ok())
    return HtmlPage(503, "<h1>Logout could not finish</h1>");
  const std::string path = "=deleted; Path=" + CookiePath(ctx);
  auto res = RedirectTo(ctx.cfg.base_uri + "/login");
  res.add_header("Set-Cookie", ctx.cfg.session_cookie_name + path +
                                   "; Max-Age=0; HttpOnly; SameSite=Lax");
  ClearSecondFactor(ctx, req, res);
  res.add_header("Set-Cookie",
                 "gh_csrf" + path + "; Max-Age=0; SameSite=Strict");
  return res;
}

void RegisterSecondFactorRoutes(crow::SimpleApp& app, ServerContext& ctx) {
  const std::string& base_uri = ctx.cfg.base_uri;

  // ---- For nginx (auth_request) ----
  // /status always succeeds and names the administrator or "none";
  // /require fails without one.
  app.route_dynamic(base_uri + "/api/mfa/status")
      .methods("GET"_method)([&ctx](const crow::request& req) {
        if (!ctx.db.ConnectForThread().ok()) return crow::response(503);
        const std::string uid = SecondFactorUid(ctx, req);
        crow::response res(204);
        res.set_header("X-Second-Factor", uid.empty() ? "none" : uid);
        return res;
      });
  app.route_dynamic(base_uri + "/api/mfa/require")
      .methods("GET"_method)([&ctx](const crow::request& req) {
        if (!ctx.db.ConnectForThread().ok()) return crow::response(503);
        const std::string uid = SecondFactorUid(ctx, req);
        crow::response res(uid.empty() ? 401 : 204);
        if (!uid.empty()) res.set_header("X-Second-Factor", uid);
        return res;
      });

  // ---- Logout link of the services behind the same nginx ----
  // A foreign page could open it as well, so only a request that the browser
  // marks as coming from this host signs out directly.
  app.route_dynamic(base_uri + "/auth/signout")
      .methods("GET"_method)([&ctx](const crow::request& req) {
        if (!ctx.db.ConnectForThread().ok())
          return HtmlPage(503, "<h1>Database unavailable</h1>");
        const auto session = LoadSession(ctx, req);
        if (req.get_header_value("Sec-Fetch-Site") == "same-origin" ||
            (!session && SecondFactorUid(ctx, req).empty()))
          return SignOut(ctx, req);
        if (!session) {
          // Only the second factor is left, there is no token to check.
          auto res = RedirectTo(ctx.cfg.base_uri + "/login");
          return res;
        }
        return HtmlPage(200, Page(ctx, "Sign out",
                                  "<div class=\"card\"><p>Sign out <b>" +
                                      HtmlEscape(session->uid) +
                                      "</b> everywhere?</p>" +
                                      LogoutForm(ctx, *session) + "</div>"));
      });

  // ---- Enter the code ----
  app.route_dynamic(base_uri + "/mfa")
      .methods("GET"_method, "POST"_method)([&ctx](const crow::request& req) {
        const std::string& B = ctx.cfg.base_uri;
        if (!ctx.db.ConnectForThread().ok())
          return HtmlPage(503, "<h1>Database unavailable</h1>");
        if (!ctx.cfg.admin_second_factor) return RedirectTo(B + "/portal");
        const char* wanted = req.url_params.get("next");
        const std::string next = wanted != nullptr ? SafeNext(wanted) : "";
        const auto session = LoadSession(ctx, req);
        if (!session) {
          auto res = RedirectTo(B + "/login");
          if (!next.empty()) SetNext(ctx, res, next);
          return res;
        }
        if (!IsAdminUid(ctx, session->uid)) {
          auto res = HtmlPage(
              403, Page(ctx, "Administrators only",
                        "<div class=\"card\"><p>This page is for "
                        "administrators. You are signed in as <b>" +
                            HtmlEscape(session->uid) + "</b>.</p><a href=\"" +
                            B + "/portal\">To the portal</a></div>" +
                            LogoutForm(ctx, *session)));
          SetNext(ctx, res, "");
          return res;
        }
        if (req.method == "GET"_method && !next.empty()) {
          // Without the parameter, so that the cookie counts from here on.
          auto res = RedirectTo(B + "/mfa");
          SetNext(ctx, res, next);
          return res;
        }
        if (SecondFactorUid(ctx, req) == session->uid) {
          if (!ctx.sessions.SetMfaState(session->sid, kMfaVerified).ok())
            return HtmlPage(503, "<h1>Database unavailable</h1>");
          auto res = RedirectTo(NextOrPortal(ctx, req));
          SetNext(ctx, res, "");
          return res;
        }
        const auto row = ctx.second_factor.Get(session->uid);
        if (!row.ok()) return HtmlPage(503, "<h1>Database unavailable</h1>");
        if (!row.value().has_value()) return RedirectTo(B + "/mfa/setup");
        if (req.method == "GET"_method)
          return HtmlPage(200, CodePage(ctx, *session, ""));
        if (!CsrfOkForm(req, *session))
          return HtmlPage(403, "<h1>Invalid CSRF token</h1>");
        return CheckCode(ctx, req, *session, *row.value());
      });

  // ---- Set up ----
  app.route_dynamic(base_uri + "/mfa/setup")
      .methods("GET"_method, "POST"_method)([&ctx](const crow::request& req) {
        const std::string& B = ctx.cfg.base_uri;
        if (!ctx.db.ConnectForThread().ok())
          return HtmlPage(503, "<h1>Database unavailable</h1>");
        if (!ctx.cfg.admin_second_factor) return RedirectTo(B + "/portal");
        const auto session = LoadSession(ctx, req);
        if (!session) return RedirectTo(B + "/login");
        if (!IsAdminUid(ctx, session->uid))
          return HtmlPage(403, "<h1>Forbidden</h1>");
        const auto row = ctx.second_factor.Get(session->uid);
        if (!row.ok()) return HtmlPage(503, "<h1>Database unavailable</h1>");
        // Someone who only knows the password must not register a phone.
        if (row.value().has_value() && session->mfa_state != kMfaVerified)
          return RedirectTo(B + "/mfa");
        if (req.get_header_value("X-Internal-Network") != "1")
          return HtmlPage(
              403, Page(ctx, "Set up the second factor",
                        "<div class=\"card\"><p>For security, this works only "
                        "from the internal network of the lab host, not over "
                        "the Internet. Sign in there once and scan the QR code "
                        "with an authenticator app.</p></div>" +
                            LogoutForm(ctx, *session)));
        if (req.method == "GET"_method) {
          auto secret = core::RandomBytes(20);
          if (!secret.ok()) return HtmlPage(500, "<h1>Internal error</h1>");
          return SetupPage(ctx, *session, secret.value(), "");
        }
        if (!CsrfOkForm(req, *session))
          return HtmlPage(403, "<h1>Invalid CSRF token</h1>");
        return FinishSetup(ctx, req, *session);
      });
}

}  // namespace gatehouse::app
