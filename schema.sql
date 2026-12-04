-- Co-parent expenses: database schema.
-- Safe to run on every start: every statement only creates what is missing.

-- The two parents. Passwords are stored only as salted scrypt hashes.
CREATE TABLE IF NOT EXISTS users (
  id          SERIAL PRIMARY KEY,
  name        TEXT NOT NULL,
  email       TEXT NOT NULL UNIQUE,              -- stored lowercase
  pass_hash   TEXT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Logged-in sessions. Only a hash of the token is stored.
CREATE TABLE IF NOT EXISTS sessions (
  token_hash  TEXT PRIMARY KEY,
  user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at  TIMESTAMPTZ NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions (user_id);

CREATE TABLE IF NOT EXISTS children (
  id    SERIAL PRIMARY KEY,
  name  TEXT NOT NULL UNIQUE
);

-- Categories and their default split: the share the OTHER parent owes, in percent.
CREATE TABLE IF NOT EXISTS categories (
  id             SERIAL PRIMARY KEY,
  name           TEXT NOT NULL UNIQUE,
  default_share  NUMERIC(5,2) NOT NULL DEFAULT 50 CHECK (default_share >= 0 AND default_share <= 100),
  sort_order     INTEGER NOT NULL DEFAULT 0
);

-- One row per shared expense.
CREATE TABLE IF NOT EXISTS expenses (
  id            SERIAL PRIMARY KEY,
  title         TEXT NOT NULL,
  category_id   INTEGER NOT NULL REFERENCES categories(id),
  child_ids     INTEGER[] NOT NULL DEFAULT '{}',
  provider      TEXT,
  purchase_date DATE NOT NULL,
  report_month  TEXT NOT NULL CHECK (report_month ~ '^\d{4}-\d{2}$'),   -- month it is settled in, e.g. 2026-11
  amount        NUMERIC(10,2) NOT NULL CHECK (amount > 0),
  paid_by       INTEGER NOT NULL REFERENCES users(id),
  other_share   NUMERIC(5,2) NOT NULL CHECK (other_share >= 0 AND other_share <= 100), -- % the other parent owes
  owed          NUMERIC(10,2) NOT NULL,                                  -- amount x other_share, rounded to cents
  status        TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'paid')),
  notes         TEXT,
  created_by    INTEGER NOT NULL REFERENCES users(id),
  updated_by    INTEGER REFERENCES users(id),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  deleted_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS expenses_month_idx ON expenses (report_month) WHERE deleted_at IS NULL;

-- Receipt files (photo or PDF), kept as the record of each expense.
CREATE TABLE IF NOT EXISTS receipt_files (
  id          SERIAL PRIMARY KEY,
  expense_id  INTEGER REFERENCES expenses(id) ON DELETE CASCADE,  -- null until the expense is saved
  mime        TEXT NOT NULL,
  bytes       BYTEA NOT NULL,
  size        INTEGER NOT NULL,
  ocr_text    TEXT,
  uploaded_by INTEGER NOT NULL REFERENCES users(id),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS receipt_files_expense_idx ON receipt_files (expense_id);

-- A month marked as paid: who paid whom, how much, when.
CREATE TABLE IF NOT EXISTS settlements (
  id          SERIAL PRIMARY KEY,
  month       TEXT NOT NULL UNIQUE CHECK (month ~ '^\d{4}-\d{2}$'),
  from_user   INTEGER REFERENCES users(id),     -- null when the month was even
  to_user     INTEGER REFERENCES users(id),
  amount      NUMERIC(10,2) NOT NULL,
  paid_on     DATE NOT NULL,
  note        TEXT,
  created_by  INTEGER NOT NULL REFERENCES users(id),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
