-- Rode no Console do D1 (banco microfoodbr), UM comando de cada vez, na ordem.
-- ANTES de publicar o código novo no GitHub.

CREATE TABLE IF NOT EXISTS merchant_mp (
  merchant_id INTEGER PRIMARY KEY,
  mp_user_id TEXT,
  access_token_enc TEXT NOT NULL,
  refresh_token_enc TEXT,
  expires_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (merchant_id) REFERENCES merchants(id) ON DELETE CASCADE
);

ALTER TABLE orders ADD COLUMN online_pay INTEGER NOT NULL DEFAULT 0;

ALTER TABLE orders ADD COLUMN mp_payment_id TEXT;
