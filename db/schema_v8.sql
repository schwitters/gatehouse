PRAGMA user_version = 8;

-- Second factor of administrators (TOTP, RFC 6238). The secret is encrypted
-- with the master key; last_step makes every code usable only once.
CREATE TABLE admin_totp (
  uid TEXT PRIMARY KEY,
  nonce BLOB NOT NULL,
  secret_enc BLOB NOT NULL,
  last_step INTEGER NOT NULL,
  failures INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE admin_recovery_code (
  uid TEXT NOT NULL REFERENCES admin_totp(uid) ON DELETE CASCADE,
  code_hash BLOB NOT NULL,
  PRIMARY KEY (uid, code_hash)
);

-- Browsers that have shown a valid code. Outlives the portal session.
CREATE TABLE second_factor_session (
  token_hash BLOB PRIMARY KEY,
  uid TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);
