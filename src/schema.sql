CREATE TABLE IF NOT EXISTS users (
  id uuid PRIMARY KEY,
  email text UNIQUE NOT NULL,
  password_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash text PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  csrf text NOT NULL,
  expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS links (
  id uuid PRIMARY KEY,
  owner_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code text CONSTRAINT links_code_key UNIQUE NOT NULL CHECK (code ~ '^[A-Za-z0-9_-]{3,40}$'),
  destination text NOT NULL,
  enabled boolean NOT NULL DEFAULT true,
  version integer NOT NULL DEFAULT 1,
  revision bigint NOT NULL DEFAULT 1,
  state text NOT NULL DEFAULT 'PENDING' CHECK (state IN ('SAFE','PENDING','UNKNOWN','SUSPICIOUS','BLOCKED')),
  risk_score integer CHECK (risk_score BETWEEN 0 AND 100),
  reasons jsonb NOT NULL DEFAULT '[]',
  summary text,
  final_url text,
  scanned_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS links_owner ON links(owner_id, created_at DESC);
CREATE TABLE IF NOT EXISTS scan_jobs (
  link_id uuid NOT NULL REFERENCES links(id) ON DELETE CASCADE,
  version integer NOT NULL,
  state text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued','running','done')),
  attempts integer NOT NULL DEFAULT 0,
  ready_at timestamptz NOT NULL DEFAULT now(),
  lease_until timestamptz,
  lease_token uuid,
  last_enqueued_at timestamptz,
  PRIMARY KEY (link_id, version)
);
CREATE INDEX IF NOT EXISTS scan_due ON scan_jobs(state, ready_at, lease_until);
CREATE TABLE IF NOT EXISTS clicks (
  id uuid PRIMARY KEY,
  link_id uuid NOT NULL REFERENCES links(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL,
  device text NOT NULL CHECK (device IN ('mobile','desktop','tablet','unknown')),
  referrer text NOT NULL
);
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.columns
    WHERE table_schema=current_schema() AND table_name='clicks' AND column_name='clicked_at')
  AND NOT EXISTS (SELECT 1 FROM information_schema.columns
    WHERE table_schema=current_schema() AND table_name='clicks' AND column_name='created_at') THEN
    ALTER TABLE clicks RENAME COLUMN clicked_at TO created_at;
  END IF;
END $$;
CREATE INDEX IF NOT EXISTS clicks_link_time ON clicks(link_id, created_at);
