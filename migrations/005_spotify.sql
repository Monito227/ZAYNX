CREATE TABLE IF NOT EXISTS spotify_tokens(
 id integer PRIMARY KEY CHECK(id=1),
 access_token text NOT NULL,
 refresh_token text NOT NULL,
 expires_at timestamptz NOT NULL,
 scope text NOT NULL DEFAULT '',
 updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS spotify_state(
 state text PRIMARY KEY,
 created_at timestamptz NOT NULL DEFAULT now()
);
