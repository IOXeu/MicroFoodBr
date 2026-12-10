PRAGMA foreign_keys = ON;

-- Comerciantes cadastrados na plataforma MicroFood.dev.
CREATE TABLE IF NOT EXISTS merchants (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  business_name TEXT NOT NULL,
  owner_name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  phone TEXT,
  city TEXT NOT NULL,
  state TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  -- Dados da loja (já aplicados no banco D1 em 24/11/2026; mantidos aqui como documentação).
  -- As tabelas merchant_photos e merchant_photo_swaps também existem no banco e ainda serão documentadas aqui.
  theme TEXT,
  skin INTEGER NOT NULL DEFAULT 1,
  category TEXT,
  logo_url TEXT,
  cover_url TEXT,
  delivery_time TEXT,
  opening_days TEXT,
  opening_hours TEXT,
  cep TEXT,
  -- Chave Pix direta do lojista (criada sozinha pelo Worker na primeira vez que for usada)
  pix_key TEXT,
  plan TEXT NOT NULL DEFAULT 'trial' CHECK (plan IN ('trial', 'monthly')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'past_due', 'suspended', 'cancelled')),
  trial_ends_at TEXT NOT NULL,
  next_billing_at TEXT,
  mercado_pago_payment_id TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Credenciais do painel do comerciante. A senha deve ser armazenada com hash,
-- nunca em texto puro.
CREATE TABLE IF NOT EXISTS merchant_users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  merchant_id INTEGER NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'owner' CHECK (role IN ('owner', 'staff')),
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
  last_login_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (merchant_id) REFERENCES merchants(id) ON DELETE CASCADE
);

-- Cardápio publicado por cada comerciante. A imagem fica no D1 como BLOB;
-- image_url é mantida para compatibilidade com registros antigos.
CREATE TABLE IF NOT EXISTS menu_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  merchant_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  description TEXT,
  category TEXT NOT NULL DEFAULT 'Lanches',
  price_cents INTEGER NOT NULL CHECK (price_cents > 0),
  image_url TEXT,
  image_blob BLOB,
  image_mime TEXT,
  image_updated_at TEXT,
  available INTEGER NOT NULL DEFAULT 1 CHECK (available IN (0, 1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (merchant_id) REFERENCES merchants(id) ON DELETE CASCADE,
  CHECK (image_blob IS NULL OR image_mime IN ('image/jpeg', 'image/png', 'image/webp'))
);

-- Controle das imagens da vitrine: até 20 imagens ativas e 6 substituições
-- por mês por loja. O limite é aplicado pela API ao inserir/substituir.
CREATE TABLE IF NOT EXISTS merchant_photo_usage (
  merchant_id INTEGER PRIMARY KEY,
  replacement_month TEXT NOT NULL,
  replacements_used INTEGER NOT NULL DEFAULT 0 CHECK (replacements_used BETWEEN 0 AND 6),
  FOREIGN KEY (merchant_id) REFERENCES merchants(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_menu_items_merchant_available ON menu_items(merchant_id, available);

-- Pedidos feitos pelos clientes no cardápio público.
CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  merchant_id INTEGER NOT NULL,
  customer_name TEXT NOT NULL,
  customer_phone TEXT NOT NULL,
  delivery_address TEXT,
  notes TEXT,
  total_cents INTEGER NOT NULL CHECK (total_cents > 0),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'confirmed', 'preparing', 'ready', 'delivered', 'cancelled')),
  -- Controle de vendas (frente de caixa). Em bancos já existentes, aplique migracao-caixa.sql.
  source TEXT NOT NULL DEFAULT 'site',
  payment_method TEXT,
  paid INTEGER NOT NULL DEFAULT 0,
  -- Pagamento online (Mercado Pago do lojista). Em bancos já existentes, aplique migracao-pagamento.sql.
  online_pay INTEGER NOT NULL DEFAULT 0,
  mp_payment_id TEXT,
  -- Forma de pagamento escolhida pelo cliente: mp, pix, entrega_dinheiro, entrega_cartao, entrega_pix (criada sozinha pelo Worker)
  pay_choice TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (merchant_id) REFERENCES merchants(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS order_items (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  order_id INTEGER NOT NULL,
  menu_item_id INTEGER NOT NULL,
  item_name TEXT NOT NULL,
  unit_price_cents INTEGER NOT NULL CHECK (unit_price_cents > 0),
  quantity INTEGER NOT NULL CHECK (quantity > 0),
  subtotal_cents INTEGER NOT NULL CHECK (subtotal_cents > 0),
  FOREIGN KEY (order_id) REFERENCES orders(id) ON DELETE CASCADE,
  FOREIGN KEY (menu_item_id) REFERENCES menu_items(id) ON DELETE RESTRICT
);

-- Assinatura do comerciante e histórico da cobrança.
CREATE TABLE IF NOT EXISTS subscriptions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  merchant_id INTEGER NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'trial' CHECK (status IN ('trial', 'active', 'past_due', 'cancelled')),
  amount_cents INTEGER NOT NULL DEFAULT 4700 CHECK (amount_cents > 0),
  trial_ends_at TEXT NOT NULL,
  paid_until TEXT,
  mercado_pago_payment_id TEXT UNIQUE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (merchant_id) REFERENCES merchants(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS payment_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  merchant_id INTEGER NOT NULL,
  provider TEXT NOT NULL DEFAULT 'mercado_pago',
  external_id TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL,
  amount_cents INTEGER NOT NULL CHECK (amount_cents > 0),
  payload TEXT,
  received_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (merchant_id) REFERENCES merchants(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_merchants_status ON merchants(status);
CREATE INDEX IF NOT EXISTS idx_merchants_city_state ON merchants(city, state);
CREATE INDEX IF NOT EXISTS idx_merchant_users_merchant ON merchant_users(merchant_id);
CREATE INDEX IF NOT EXISTS idx_orders_merchant_status ON orders(merchant_id, status);
CREATE INDEX IF NOT EXISTS idx_orders_created_at ON orders(created_at);
CREATE INDEX IF NOT EXISTS idx_order_items_order ON order_items(order_id);
CREATE INDEX IF NOT EXISTS idx_subscriptions_status ON subscriptions(status);
CREATE INDEX IF NOT EXISTS idx_payment_events_merchant ON payment_events(merchant_id);

-- Conexão do lojista com a própria conta do Mercado Pago (tokens guardados criptografados).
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

-- Fotos dos produtos (guardadas no D1, coluna data). O tipo 'produto' é o usado pelo cardápio.
CREATE TABLE IF NOT EXISTS merchant_photos (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  merchant_id INTEGER NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('logo','cover','dish','produto')),
  menu_item_id INTEGER,
  object_key TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  data TEXT,
  FOREIGN KEY (merchant_id) REFERENCES merchants(id) ON DELETE CASCADE,
  FOREIGN KEY (menu_item_id) REFERENCES menu_items(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_merchant_photos_merchant ON merchant_photos(merchant_id);

CREATE TRIGGER IF NOT EXISTS merchants_updated_at
AFTER UPDATE ON merchants
BEGIN
  UPDATE merchants SET updated_at = CURRENT_TIMESTAMP WHERE id = NEW.id;
END;

CREATE TRIGGER IF NOT EXISTS menu_items_updated_at
AFTER UPDATE ON menu_items
BEGIN
  UPDATE menu_items SET updated_at = CURRENT_TIMESTAMP WHERE id = NEW.id;
END;

CREATE TRIGGER IF NOT EXISTS orders_updated_at
AFTER UPDATE ON orders
BEGIN
  UPDATE orders SET updated_at = CURRENT_TIMESTAMP WHERE id = NEW.id;
END;

CREATE TRIGGER IF NOT EXISTS subscriptions_updated_at
AFTER UPDATE ON subscriptions
BEGIN
  UPDATE subscriptions SET updated_at = CURRENT_TIMESTAMP WHERE id = NEW.id;
END;

-- Usuário administrador inicial do painel. A senha real deve ser configurada
-- pelo ambiente de produção e armazenada com hash.
CREATE TABLE IF NOT EXISTS admin_users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_admin_users_active ON admin_users(active);

-- Não insira senhas aqui. O usuário administrador deve ser criado por um fluxo
-- seguro de configuração usando hash de senha.
-- INSERT INTO admin_users (email, password_hash) VALUES ('hdmicro@gmail.com', '<HASH_SEGURO>');

-- O link mpago.la/1vDrXCj é um link de pagamento manual. A confirmação
-- automática exige webhook/API oficial do Mercado Pago e não é simulada neste schema.
