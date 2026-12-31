CREATE TABLE IF NOT EXISTS images(id text PRIMARY KEY, data bytea NOT NULL, mime text NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
