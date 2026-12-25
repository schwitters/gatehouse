"""Second factor of administrators, against a local server and database."""
import base64
import hashlib
import hmac
import http.client
import os
from pathlib import Path
import re
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse


def totp(secret, step):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    at = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[at:at + 4])[0] & 0x7fffffff) % 1000000:06d}"


with tempfile.TemporaryDirectory(prefix="gatehouse-2fa-") as directory:
    database = str(Path(directory) / "test.db")
    endpoint = str(Path(directory) / "server.sock")
    environment = dict(os.environ, GATEHOUSE_MASTER_KEY_HEX="11" * 32)
    with open(Path(directory) / "server.log", "w+") as log:
        process = subprocess.Popen(
            [sys.argv[1], "--db", database, "--unix-socket", endpoint,
             "--realm", "LOCAL.INVALID", "--secure-cookies", "--threads", "4",
             "--base-uri", "/gate", "--public-base-url", "https://lab.example.org",
             "--admin-uids", "boss,chief", "--admin-second-factor"],
            cwd=sys.argv[2], env=environment, stdout=log, stderr=log)
        try:
            def request(method, path, body=None, cookies=None, internal=False, extra=None):
                connection = http.client.HTTPConnection("localhost", timeout=5)
                connection.sock = socket.socket(socket.AF_UNIX)
                connection.sock.settimeout(5)
                connection.sock.connect(endpoint)
                headers = {"Content-Type": "application/x-www-form-urlencoded",
                           "X-Internal-Network": "1" if internal else "0",
                           **(extra or {})}
                if cookies:
                    headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
                connection.request(method, path, body and urllib.parse.urlencode(body), headers)
                response = connection.getresponse()
                received = {}
                for name, value in response.getheaders():
                    if name.lower() == "set-cookie":
                        key, _, rest = value.partition("=")
                        received[key] = rest.split(";")[0]
                        assert "HttpOnly" in value or key == "gh_csrf"
                result = (response.status, dict(response.getheaders()),
                          response.read().decode(), received)
                connection.close()
                return result

            for _ in range(100):
                assert process.poll() is None, Path(directory, "server.log").read_text()
                if Path(endpoint).exists():
                    break
                time.sleep(0.05)

            # A session as /auth/login creates it; there is no KDC in this test.
            def session(uid, state):
                sid = os.urandom(32).hex()
                csrf = os.urandom(32)
                now = int(time.time())
                with sqlite3.connect(database, timeout=5) as db:
                    db.execute(
                        "INSERT INTO auth_session(sid, uid, tenant_id, created_at, "
                        "expires_at, mfa_state, csrf_secret) VALUES (?,?,?,?,?,?,?)",
                        (sid, uid, "default", now, now + 3600, state, csrf))
                return {"gh_sid": sid}, csrf.hex()

            def state_of(cookies):
                with sqlite3.connect(database, timeout=5) as db:
                    return db.execute("SELECT mfa_state FROM auth_session WHERE sid=?",
                                      (cookies["gh_sid"],)).fetchone()[0]

            def forget_failures():
                with sqlite3.connect(database, timeout=5) as db:
                    db.execute("UPDATE admin_totp SET failures=0, locked_until=0, last_step=0")

            # The password alone opens nothing.
            boss, csrf = session("boss", 1)
            for path in ("/gate/portal", "/gate/portal/changepw", "/gate/admin/tenants"):
                status, headers, _, _ = request("GET", path, cookies=boss)
                assert (status, headers["Location"]) == (302, "/gate/login"), path
            assert request("GET", "/gate/login", cookies=boss)[1]["Location"] == "/gate/mfa"
            assert request("GET", "/gate/api/admin/tenants", cookies=boss)[0] == 401
            # Nor does a session from before the requirement.
            assert request("GET", "/gate/admin/tenants", cookies=session("boss", 0)[0])[0] == 403
            assert request("GET", "/gate/api/mfa/status", cookies=boss)[1]["X-Second-Factor"] == "none"
            assert request("GET", "/gate/api/mfa/require", cookies=boss)[0] == 401

            # Setting up from outside is refused, inside it needs CSRF token and code.
            assert request("GET", "/gate/mfa", cookies=boss)[1]["Location"] == "/gate/mfa/setup"
            status, _, page, _ = request("GET", "/gate/mfa/setup", cookies=boss)
            assert status == 403 and "<svg" not in page
            status, _, page, _ = request("GET", "/gate/mfa/setup", cookies=boss, internal=True)
            assert status == 200 and "<svg" in page
            secret = re.search(r"type the key: <code>([A-Z2-7]{32})<", page).group(1)
            setup = re.search(r'name="setup" value="([0-9a-f]+)"', page).group(1)
            step = int(time.time()) // 30
            form = {"_csrf": csrf, "setup": setup, "code": totp(secret, step)}
            assert request("POST", "/gate/mfa/setup", form, boss)[0] == 403
            assert request("POST", "/gate/mfa/setup", form | {"_csrf": "x"}, boss, True)[0] == 403
            assert "This code is wrong" in request(
                "POST", "/gate/mfa/setup", form | {"code": "abc"}, boss, True)[2]
            # A key prepared in another session is not accepted.
            other, other_csrf = session("chief", 1)
            assert request("POST", "/gate/mfa/setup", form | {"_csrf": other_csrf},
                           other, True)[0] == 302
            status, _, page, received = request("POST", "/gate/mfa/setup", form, boss, True)
            assert status == 200, page
            recovery = re.findall(r"(?:[A-Z2-7]{4}-){3}[A-Z2-7]{4}", page)
            assert len(set(recovery)) == 10
            token = received["gh_2fa"]
            assert state_of(boss) == 2
            assert request("GET", "/gate/admin/tenants", cookies=boss)[0] == 200
            with sqlite3.connect(database, timeout=5) as db:
                stored = b"".join(
                    bytes(value) if isinstance(value, bytes) else str(value).encode()
                    for table in ("admin_totp", "admin_recovery_code", "second_factor_session")
                    for row in db.execute(f"SELECT * FROM {table}") for value in row)
            for clear in (secret.encode(), base64.b32decode(secret), token.encode(),
                          recovery[0].encode(), recovery[0].replace("-", "").encode()):
                assert clear not in stored

            # nginx learns it from the cookie; the cookie opens no portal.
            only = {"gh_2fa": token}
            assert request("GET", "/gate/api/mfa/status", cookies=only)[1]["X-Second-Factor"] == "boss"
            status, headers, _, _ = request("GET", "/gate/api/mfa/require", cookies=only)
            assert (status, headers["X-Second-Factor"]) == (204, "boss")
            assert request("GET", "/gate/portal", cookies=only)[1]["Location"] == "/gate/login"
            assert request("GET", "/gate/api/mfa/require", cookies={"gh_2fa": "0" * 64})[0] == 401

            # Another login in the same browser needs no code, one of another person does.
            again, _ = session("boss", 1)
            assert request("GET", "/gate/mfa", cookies=again | only)[1]["Location"] == "/gate/portal"
            assert state_of(again) == 2
            assert request("GET", "/gate/mfa", cookies=other | only)[1]["Location"] == "/gate/mfa/setup"
            assert state_of(other) == 1

            # A stranger with the password cannot register another phone, even inside.
            thief, thief_csrf = session("boss", 1)
            for method in ("GET", "POST"):
                assert request(method, "/gate/mfa/setup", form | {"_csrf": thief_csrf},
                               thief, True)[1]["Location"] == "/gate/mfa"

            # A code works once, also the one from the setup.
            def enter(cookies, token_, code, extra=None):
                return request("POST", "/gate/mfa", {"_csrf": token_, "code": code},
                               cookies | (extra or {}))
            assert enter(thief, thief_csrf, totp(secret, step))[0] == 401
            assert enter(thief, "x", "000000")[0] == 403
            forget_failures()
            step = int(time.time()) // 30
            status, headers, _, received = enter(thief, thief_csrf, totp(secret, step),
                                                 {"gh_next": "/ldap/app"})
            assert (status, headers["Location"]) == (302, "/ldap/app") and "gh_2fa" in received
            fresh, fresh_csrf = session("boss", 1)
            assert enter(fresh, fresh_csrf, totp(secret, step))[0] == 401
            assert state_of(fresh) == 1

            # Recovery codes work once, with or without dashes.
            assert enter(fresh, fresh_csrf, recovery[0].lower())[0] == 302
            fresh, fresh_csrf = session("boss", 1)
            assert enter(fresh, fresh_csrf, recovery[0])[0] == 401
            assert enter(fresh, fresh_csrf, recovery[1].replace("-", " "))[0] == 302

            # Guessing locks, also for parallel requests, and then even the right code fails.
            forget_failures()
            fresh, fresh_csrf = session("boss", 1)
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=8) as pool:
                results = list(pool.map(
                    lambda i: enter(fresh, fresh_csrf, "00000x")[0], range(16)))
            assert results.count(401) == 5 and results.count(429) == 11, results
            assert enter(fresh, fresh_csrf, totp(secret, int(time.time()) // 30))[0] == 429
            forget_failures()

            # The way back leads only to this host.
            for bad in ("//evil.example", "https://evil.example", "/\\evil.example", "/a\r\nX: y", "/a;b"):
                received = request("GET", "/gate/mfa?next=" + urllib.parse.quote(bad, safe=""))[3]
                assert "gh_next" not in received, bad
                if ";" in bad:
                    continue  # ends the cookie, cannot be part of it
                assert request("GET", "/gate/mfa", cookies=session("boss", 1)[0] | only
                               | {"gh_next": bad.replace("\r\n", "")})[1]["Location"] == "/gate/portal", bad
            status, headers, _, received = request("GET", "/gate/mfa?next=/ldap/app")
            assert headers["Location"] == "/gate/login" and received["gh_next"] == "/ldap/app"

            # Everybody else goes on without a code, but not into the administration.
            kim, _ = session("kim", 0)
            assert request("GET", "/gate/portal", cookies=kim)[0] == 200
            assert request("GET", "/gate/mfa", cookies=kim)[0] == 403
            assert request("GET", "/gate/mfa/setup", cookies=kim, internal=True)[0] == 403

            # The logout link of other services: a foreign page cannot sign anybody out.
            linked, _ = session("boss", 2)
            for origin in (None, "cross-site", "same-site", "none"):
                status, _, page, received = request(
                    "GET", "/gate/auth/signout", cookies=linked | only,
                    extra=origin and {"Sec-Fetch-Site": origin})
                assert status == 200 and "Sign out" in page and not received, origin
            assert request("GET", "/gate/api/mfa/require", cookies=only)[0] == 204
            status, headers, _, received = request(
                "GET", "/gate/auth/signout", cookies=linked,
                extra={"Sec-Fetch-Site": "same-origin"})
            assert (status, headers["Location"], received["gh_sid"]) == (302, "/gate/login", "deleted")
            assert request("GET", "/gate/portal", cookies=linked)[1]["Location"] == "/gate/login"

            # Signing out ends the second factor, too.
            assert request("POST", "/gate/auth/logout", {"_csrf": csrf}, boss | only)[3]["gh_2fa"] == "deleted"
            assert request("GET", "/gate/api/mfa/require", cookies=only)[0] == 401

            # Resetting on the host ends all sessions; afterwards it is set up again.
            fresh, _ = session("boss", 2)
            output = subprocess.run(
                [sys.argv[1], "--db", database, "--reset-second-factor", "boss"],
                cwd=sys.argv[2], capture_output=True, text=True, check=True).stdout
            assert "Second factor removed: boss" in output
            assert request("GET", "/gate/admin/tenants", cookies=fresh)[1]["Location"] == "/gate/login"
            assert request("GET", "/gate/mfa", cookies=session("boss", 1)[0])[1]["Location"] == "/gate/mfa/setup"
            with sqlite3.connect(database, timeout=5) as db:
                assert db.execute("SELECT COUNT(*) FROM second_factor_session").fetchone()[0] == 0
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
