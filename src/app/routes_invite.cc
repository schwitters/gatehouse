#include "app/routes.h"

#include <cstdio>
#include <string>

#include "app/http_utils.h"
#include "app/invite_service.h"
#include "app/invite_view.h"
#include "core/crypto_aead.h"
#include "core/hex.h"
#include "core/random.h"
#include "core/sha256.h"
#include "core/time.h"
#include "core/url.h"
#include "crow.h"
#include "crow/json.h"
#include "infra/invite_session_repo.h"
#include "infra/sqlite_transaction.h"

namespace gatehouse::app {

namespace {
constexpr std::int64_t kOtpTtlSeconds = 600;
}  // namespace

void RegisterInviteRoutes(crow::SimpleApp& app, ServerContext& ctx) {
  const std::string& base_uri = ctx.cfg.base_uri;

  // ---- Accept invite token -> invite_session cookie ----
  app.route_dynamic(base_uri + "/invite/accept").methods("GET"_method)([&ctx](const crow::request& req) {
    const auto connection = ctx.db.ConnectForThread();
    if (!connection.ok()) return HtmlPage(503, "<h1>Database unavailable</h1>");
    const std::string& B = ctx.cfg.base_uri;
    const std::string cookie_path = B.empty() ? "/" : B + "/";
    const char* t = req.url_params.get("token");
    if (t == nullptr) return HtmlPage(400, "<h1>Invalid invitation</h1>");
    const std::string token_hex = t;

    auto token_bytes = core::HexDecode(token_hex);
    if (!token_bytes.ok()) return HtmlPage(400, "<h1>Invalid invitation token</h1>");

    auto hash = core::Sha256(token_bytes.value());
    if (!hash.ok()) return HtmlPage(500, "<h1>Internal error</h1>");

    infra::SqliteTransaction transaction(ctx.db);
    auto tx = transaction.Begin();
    if (!tx.ok()) return HtmlPage(500, "<h1>Internal error</h1>");

    auto row = ctx.invites.GetByTokenHash(hash.value());
    if (!row.ok()) return HtmlPage(503, "<h1>Invitation lookup failed</h1>");
    if (!row.value().has_value()) {
      return HtmlPage(404, "<h1>Invitation not found</h1>");
    }

    const auto now = core::UnixNow();
    const auto& inv = *row.value();

    if (inv.revoked_at != 0 || inv.status == infra::InviteStatus::kRevoked) {
      return HtmlPage(410, "<h1>Invitation revoked</h1>");
    }
    if (inv.status == infra::InviteStatus::kCompleted) {
      return HtmlPage(410, "<h1>Invitation already completed</h1>");
    }
    if (inv.status == infra::InviteStatus::kExpired) {
      return HtmlPage(410, "<h1>Invitation expired</h1>");
    }
    if (inv.expires_at <= now) {
      auto expired = ctx.invites.UpdateStatus(inv.invite_id, infra::InviteStatus::kExpired, now);
      if (!expired.ok()) return HtmlPage(500, "<h1>Invitation update failed</h1>");
      auto committed = transaction.Commit();
      if (!committed.ok()) return HtmlPage(500, "<h1>Invitation update failed</h1>");
      return HtmlPage(410, "<h1>Invitation expired</h1>");
    }

    auto linked = ctx.invites.UpdateStatus(inv.invite_id, infra::InviteStatus::kLinkVerified, now);
    if (!linked.ok()) return HtmlPage(409, "<h1>Invitation unavailable</h1>");

    auto sid_bytes = core::RandomBytes(32);
    if (!sid_bytes.ok()) {
      return HtmlPage(500, "<h1>Internal error</h1>");
    }

    infra::InviteSessionRow s;
    s.sid = core::HexEncode(sid_bytes.value());
    s.invite_id = inv.invite_id;
    s.created_at = now;
    s.expires_at = now + 1800;

    auto ins = ctx.invite_sessions.Insert(s);
    if (!ins.ok()) {
      return HtmlPage(500, "<h1>Internal error</h1>");
    }

    auto cm = transaction.Commit();
    if (!cm.ok()) return HtmlPage(500, "<h1>Internal error</h1>");

    auto r = RedirectTo(B + "/invite/complete");
    r.add_header("Set-Cookie", std::string(kInviteCookie) + "=" + s.sid +
                               "; Path=" + cookie_path + "; Max-Age=1800; HttpOnly; SameSite=Lax" +
                               (ctx.cfg.secure_cookies ? "; Secure" : ""));
    return r;
  });

  // ---- Complete invite wizard (GET) ----
  app.route_dynamic(base_uri + "/invite/complete").methods("GET"_method)([&ctx](const crow::request& req) {
    const auto connection = ctx.db.ConnectForThread();
    if (!connection.ok()) return HtmlPage(503, "<h1>Database unavailable</h1>");
    const std::string& B = ctx.cfg.base_uri;
    auto is = RequireInviteSession(ctx, req);
    if (!is.has_value())
      return HtmlPage(401, "<h1>Invitation session expired</h1><p>Please open your invite link again.</p>");

    auto inv = ctx.invites.GetById(is->invite_id);
    if (!inv.ok()) return HtmlPage(503, "<h1>Invitation lookup failed</h1>");
    if (!inv.value().has_value()) return HtmlPage(404, "<h1>Invitation not found</h1>");
    const auto& row = *inv.value();
    if (row.status == infra::InviteStatus::kRevoked) return HtmlPage(410, "<h1>Invitation revoked</h1>");

    auto prof = ctx.invite_profiles.GetByInviteId(row.invite_id);
    std::string display;
    if (prof.ok() && prof.value().has_value()) display = prof.value()->display_name;

    auto verified_res = ctx.invite_otps.IsVerified(is->sid);
    const bool verified = verified_res.ok() && verified_res.value();

    // Ask for the code as long as one is valid, also after an error.
    auto issued = ctx.invite_otps.GetLastIssuedAt(is->sid);
    const bool sent = issued.ok() && issued.value().has_value() &&
                      core::UnixNow() < *issued.value() + kOtpTtlSeconds;
    const std::string err  = req.url_params.get("err")  ? req.url_params.get("err")  : "";

    const std::string html = RenderInvitation({
        ctx.cfg.instance_title, B, is->sid, row.tenant_id, row.invited_uid,
        row.invited_email, display, err, verified, sent});
    return HtmlPage(200, html);
  });

  // ---- Complete invite wizard (POST) ----
  app.route_dynamic(base_uri + "/invite/complete").methods("POST"_method)([&ctx](const crow::request& req) {
    const auto connection = ctx.db.ConnectForThread();
    if (!connection.ok()) return HtmlPage(503, "<h1>Database unavailable</h1>");
    const std::string& B = ctx.cfg.base_uri;
    auto is = RequireInviteSession(ctx, req);
    if (!is.has_value()) return HtmlPage(401, "<h1>Invitation session expired</h1>");

    const auto csrf_val = core::FormGet(req.body, "_csrf");
    if (!csrf_val.has_value() || *csrf_val != is->sid) {
      return HtmlPage(403, "<h1>Invalid CSRF token</h1>");
    }

    // HIGH-06: Verify OTP step-up before proceeding. Without this check an
    // attacker could POST directly to /invite/complete and skip email verification.
    auto verified_res = ctx.invite_otps.IsVerified(is->sid);
    if (!verified_res.ok() || !verified_res.value()) {
      return RedirectTo(B + "/invite/complete?err=Email+verification+required");
    }

    auto inv = ctx.invites.GetById(is->invite_id);
    if (!inv.ok()) return HtmlPage(503, "<h1>Invitation lookup failed</h1>");
    if (!inv.value().has_value()) return HtmlPage(404, "<h1>Invitation not found</h1>");

    const std::string display = core::FormGet(req.body, "display_name").value_or("");
    const std::string pwd1 = core::FormGet(req.body, "password").value_or("");
    const std::string pwd2 = core::FormGet(req.body, "password_confirm").value_or("");

    if (pwd1.empty() || pwd1 != pwd2) {
      return RedirectTo(B + "/invite/complete?err=Passwords+do+not+match");
    }
    if (pwd1.size() < 8) {
      return RedirectTo(B + "/invite/complete?err=Password+must+be+at+least+8+characters");
    }

    const auto completed = CompleteInvitation(ctx, {
        is->invite_id, is->sid, display, pwd1});
    if (!completed.ok()) {
      return HtmlPage(503, "<h1>Account setup could not finish</h1>"
                           "<p>Please retry later or contact an administrator.</p>");
    }

    std::string done_html;
    done_html += "<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>";
    done_html += "<title>Setup Complete \xe2\x80\x93 " + HtmlEscape(ctx.cfg.instance_title) + "</title><style>";
    done_html += "body{font-family:system-ui,Segoe UI,Roboto,Helvetica,Arial,sans-serif;margin:0;background:#f0f4f9;color:#222}";
    done_html += ".wrap{max-width:520px;margin:48px auto;padding:0 16px}";
    done_html += "h1{font-size:1.5rem;margin:0 0 4px}";
    done_html += ".subtitle{color:#555;font-size:.9em;margin:0 0 28px}";
    done_html += ".wizard{display:flex;margin-bottom:32px;border-radius:10px;overflow:hidden;background:#fff;box-shadow:0 1px 4px rgba(0,0,0,.08)}";
    done_html += ".wstep{flex:1;text-align:center;padding:12px 6px;font-size:12px;font-weight:500;color:#137333;border-bottom:3px solid #137333}";
    done_html += ".card{background:#fff;padding:28px 28px 24px;border-radius:12px;box-shadow:0 2px 8px rgba(0,0,0,.07)}";
    done_html += ".check{font-size:3rem;text-align:center;margin-bottom:16px}";
    done_html += "h2{margin:0 0 12px;font-size:1.15rem;text-align:center}";
    done_html += ".btn{display:inline-block;margin-top:20px;padding:12px 20px;border:none;border-radius:7px;font-size:1em;font-weight:600;cursor:pointer;width:100%;text-align:center;text-decoration:none}";
    done_html += ".btn-primary{background:#0b57d0;color:#fff} .btn-primary:hover{background:#0842a0}";
    done_html += "</style></head><body><div class='wrap'>";
    done_html += "<h1>Complete Invitation</h1><p class='subtitle'>&nbsp;</p>";
    done_html += "<div class='wizard'>";
    done_html += "<div class='wstep'>1. Verify Email</div>";
    done_html += "<div class='wstep'>2. Enter Code</div>";
    done_html += "<div class='wstep'>3. Set Password</div>";
    done_html += "</div>";
    done_html += "<div class='card'>";
    done_html += "<div class='check'>\xe2\x9c\x93</div>";
    done_html += "<h2>You're all set!</h2>";
    done_html += "<p style='text-align:center;color:#555;font-size:.93em'>Your invitation has been completed. You can now sign in with your new credentials.</p>";
    done_html += "<a href='" + B + "/login' class='btn btn-primary'>Sign In</a>";
    done_html += "</div></div></body></html>";

    const std::string cookie_path = B.empty() ? "/" : B + "/";
    auto r = HtmlPage(200, done_html);
    r.add_header("Set-Cookie", std::string(kInviteCookie) + "=deleted; Path=" + cookie_path + "; Max-Age=0; HttpOnly; SameSite=Lax");
    return r;
  });

  // ---- Send OTP email ----
  app.route_dynamic(base_uri + "/invite/otp/send").methods("POST"_method)([&ctx](const crow::request& req) {
    const auto connection = ctx.db.ConnectForThread();
    if (!connection.ok()) return HtmlPage(503, "<h1>Database unavailable</h1>");
    const std::string& B = ctx.cfg.base_uri;
    auto is = RequireInviteSession(ctx, req);
    if (!is.has_value()) return HtmlPage(401, "<h1>Invitation session expired</h1>");

    const auto csrf_val = core::FormGet(req.body, "_csrf");
    if (!csrf_val.has_value() || *csrf_val != is->sid) {
      return HtmlPage(403, "<h1>Invalid CSRF token</h1>");
    }

    const std::int64_t now = core::UnixNow();

    // Cooldown check (rate limiting).
    auto last_issued = ctx.invite_otps.GetLastIssuedAt(is->sid);
    if (!last_issued.ok()) return HtmlPage(500, "<h1>Internal error</h1>");
    if (last_issued.value().has_value()) {
      const std::int64_t diff = now - last_issued.value().value();
      if (diff < 60) {
        return RedirectTo(B + "/invite/complete?err=Please+wait+60+seconds+before+requesting+a+new+code");
      }
    }

    auto inv = ctx.invites.GetById(is->invite_id);
    if (!inv.ok()) return HtmlPage(503, "<h1>Invitation lookup failed</h1>");
    if (!inv.value().has_value()) return HtmlPage(404, "<h1>Invitation not found</h1>");
    const auto& row = *inv.value();

    // Refresh email from LDAP in case it changed since the invite was created.
    std::string send_to_email = row.invited_email;
    if (!row.invited_uid.empty()) {
      std::optional<std::string> fresh_mail;
      if (ctx.ldap_dir.has_value()) {
        auto lr = ctx.ldap_dir->LookupMail(row.tenant_id, row.invited_uid);
        if (lr.ok() && lr.value().has_value()) fresh_mail = lr.value();
      } else if (!ctx.cfg.ldif_path.empty()) {
        fresh_mail = ctx.ldif_dir.LookupMail(row.tenant_id, row.invited_uid);
      }
      if (fresh_mail.has_value() && !fresh_mail->empty() && *fresh_mail != row.invited_email) {
        std::fprintf(stderr, "[gatehouse][invite] email updated for %s/%s: %s -> %s\n",
                     row.tenant_id.c_str(), row.invited_uid.c_str(),
                     row.invited_email.c_str(), fresh_mail->c_str());
        const auto updated = ctx.invites.UpdateEmail(row.invite_id, *fresh_mail);
        if (!updated.ok()) return HtmlPage(500, "<h1>Invitation update failed</h1>");
        send_to_email = *fresh_mail;
      }
    }

    // HIGH-03: Rejection-sampling to eliminate modular bias in the OTP.
    constexpr unsigned int kRange = 900000U;
    constexpr unsigned int kLimit = ((~0U) - (~0U) % kRange);
    unsigned int v = 0;
    for (int attempt = 0; attempt < 32; ++attempt) {
      auto rnd = core::RandomBytes(4);
      if (!rnd.ok()) return HtmlPage(500, "<h1>Internal error</h1>");
      v = (static_cast<unsigned int>(rnd.value()[0]) << 24) |
          (static_cast<unsigned int>(rnd.value()[1]) << 16) |
          (static_cast<unsigned int>(rnd.value()[2]) <<  8) |
          (static_cast<unsigned int>(rnd.value()[3]) <<  0);
      if (v < kLimit) break;
    }
    const std::string otp = std::to_string((v % kRange) + 100000U);

    std::vector<std::uint8_t> otp_bytes(otp.begin(), otp.end());
    auto h = core::Sha256(otp_bytes);
    if (!h.ok()) return HtmlPage(500, "<h1>Internal error</h1>");

    const auto removed = ctx.invite_otps.DeleteBySid(is->sid);
    if (!removed.ok()) return HtmlPage(500, "<h1>OTP update failed</h1>");

    auto otp_id_bytes = core::RandomBytes(16);
    if (!otp_id_bytes.ok()) return HtmlPage(500, "<h1>Internal error</h1>");

    infra::InviteOtpRow o;
    o.otp_id       = core::HexEncode(otp_id_bytes.value());
    o.sid          = is->sid;
    o.otp_hash     = std::move(h.value());
    o.issued_at    = now;
    o.expires_at   = now + kOtpTtlSeconds;
    o.attempts     = 0;
    o.max_attempts = 5;

    auto ins = ctx.invite_otps.Insert(o);
    if (!ins.ok()) return HtmlPage(500, "<h1>Internal error</h1>");

    const std::string subject  = "[" + ctx.cfg.instance_title + "] Your email verification code";
    const std::string body_txt =
        "Your " + ctx.cfg.instance_title + " verification code is:\n\n" + otp + "\n\n"
        "It expires in 10 minutes.\n";

    auto mail_rc = ctx.email.SendText(send_to_email, subject, body_txt);
    if (!mail_rc.ok()) return HtmlPage(502, "<h1>Mail send failed</h1>");

    const auto sent_status = ctx.invites.UpdateStatus(row.invite_id, infra::InviteStatus::kStepupSent, now);
    if (!sent_status.ok()) return HtmlPage(500, "<h1>Invitation update failed</h1>");
    return RedirectTo(B + "/invite/complete?sent=1");
  });

  // ---- Verify OTP ----
  app.route_dynamic(base_uri + "/invite/otp/verify").methods("POST"_method)([&ctx](const crow::request& req) {
    const auto connection = ctx.db.ConnectForThread();
    if (!connection.ok()) return HtmlPage(503, "<h1>Database unavailable</h1>");
    const std::string& B = ctx.cfg.base_uri;
    auto is = RequireInviteSession(ctx, req);
    if (!is.has_value()) return HtmlPage(401, "<h1>Invitation session expired</h1>");

    const auto csrf_val = core::FormGet(req.body, "_csrf");
    if (!csrf_val.has_value() || *csrf_val != is->sid) {
      return HtmlPage(403, "<h1>Invalid CSRF token</h1>");
    }

    const std::string code = core::FormGet(req.body, "code").value_or("");
    if (code.size() < 4 || code.size() > 10) return RedirectTo(B + "/invite/complete?err=invalid+code");

    std::vector<std::uint8_t> otp_bytes(code.begin(), code.end());
    auto h = core::Sha256(otp_bytes);
    if (!h.ok()) return HtmlPage(500, "<h1>Internal error</h1>");

    const std::int64_t now = core::UnixNow();
    auto ok = ctx.invite_otps.VerifyAndConsume(is->sid, h.value(), now);
    if (!ok.ok()) return HtmlPage(500, "<h1>Internal error</h1>");
    if (!ok.value()) return RedirectTo(B + "/invite/complete?err=wrong+code");

    auto inv_otp = ctx.invites.GetById(is->invite_id);
    if (inv_otp.ok() && inv_otp.value().has_value()) {
      const auto verified_status = ctx.invites.UpdateStatus(is->invite_id, infra::InviteStatus::kStepupVerified, now);
      if (!verified_status.ok()) return HtmlPage(500, "<h1>Invitation update failed</h1>");
    }
    return RedirectTo(B + "/invite/complete?ok=1");
  });
}

}  // namespace gatehouse::app
