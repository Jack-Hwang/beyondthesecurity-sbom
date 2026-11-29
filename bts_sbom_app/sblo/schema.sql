-- sblo graph store schema (SQLite — the deliberate replacement for Understand's proprietary .und
-- format: a database our own tools, backups and audits can read). Shapes follow the recovered
-- PART 9 §1 draft of docs/UNDERSTAND_REA_FINDINGS.md, extended with provenance and build captures.

CREATE TABLE IF NOT EXISTS files (
  id      INTEGER PRIMARY KEY,
  path    TEXT NOT NULL UNIQUE,
  lang    TEXT NOT NULL,
  sha     TEXT,
  mtime   REAL,
  age_days REAL
);

CREATE TABLE IF NOT EXISTS entities (
  id       INTEGER PRIMARY KEY,
  name     TEXT NOT NULL,
  longname TEXT NOT NULL,
  kind     TEXT NOT NULL,          -- Understand kind grammar: "py function", "c file", ...
  lang     TEXT NOT NULL,
  file_id  INTEGER REFERENCES files(id),
  line     INTEGER,
  col      INTEGER,
  typetext TEXT,
  value    TEXT
);

CREATE TABLE IF NOT EXISTS refs (
  id      INTEGER PRIMARY KEY,
  from_id INTEGER NOT NULL REFERENCES entities(id),
  kind    TEXT NOT NULL,           -- call / import / include / definein / use ...
  to_id   INTEGER REFERENCES entities(id),
  to_name TEXT,                    -- unresolved callees keep their name (never guessed to an id)
  file_id INTEGER REFERENCES files(id),
  line    INTEGER,
  col     INTEGER
);

CREATE TABLE IF NOT EXISTS comments (
  ent_id INTEGER REFERENCES entities(id),
  style  TEXT,
  text   TEXT
);

CREATE TABLE IF NOT EXISTS metrics (
  ent_id INTEGER,
  name   TEXT,
  value  REAL
);

CREATE TABLE IF NOT EXISTS metric_defs (
  id        TEXT PRIMARY KEY,
  name      TEXT,
  category  TEXT,
  agg       TEXT,
  description TEXT
);

CREATE TABLE IF NOT EXISTS arch_nodes (
  id       INTEGER PRIMARY KEY,
  parent_id INTEGER REFERENCES arch_nodes(id),
  name     TEXT NOT NULL,
  auto_rule TEXT
);

CREATE TABLE IF NOT EXISTS arch_members (
  arch_id INTEGER REFERENCES arch_nodes(id),
  ent_id  INTEGER REFERENCES entities(id)
);

-- build-watch captures (the buildspy lane): what the build REALLY compiled
CREATE TABLE IF NOT EXISTS build_records (
  id         INTEGER PRIMARY KEY,
  build_id   TEXT NOT NULL,
  ts         TEXT,
  toolchain  TEXT,
  source     TEXT NOT NULL,
  output     TEXT,
  flags      TEXT,
  command    TEXT
);

-- provenance (the git lane): who wrote what, when, how old
CREATE TABLE IF NOT EXISTS provenance (
  file_id        INTEGER PRIMARY KEY REFERENCES files(id),
  authors        TEXT,
  commit_count   INTEGER,
  last_hash      TEXT,
  last_iso_date  TEXT,
  days_since_modified REAL
);

-- SBOM components (a component = one analysed file/package row promoted to the bill of materials)
CREATE TABLE IF NOT EXISTS components (
  id          INTEGER PRIMARY KEY,
  file_id     INTEGER REFERENCES files(id),
  name        TEXT NOT NULL,
  version     TEXT DEFAULT 'unknown',
  licenses    TEXT,
  in_cycle    INTEGER DEFAULT 0,   -- the SBOM risk field: 1 = this file sits in a dependency cycle
  layer       INTEGER,             -- supply-chain layer (0 = leaf, higher = depends on lower layers)
  reach_count INTEGER,             -- how many components transitively depend on it
  risk_score  REAL
);

CREATE TABLE IF NOT EXISTS bom_dependencies (
  bom_id INTEGER REFERENCES components(id),
  dep_id INTEGER REFERENCES components(id),
  PRIMARY KEY (bom_id, dep_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_components_file ON components(file_id);
CREATE INDEX IF NOT EXISTS idx_entities_longname ON entities(longname);
CREATE INDEX IF NOT EXISTS idx_entities_kind ON entities(kind);
CREATE INDEX IF NOT EXISTS idx_refs_from ON refs(from_id);
CREATE INDEX IF NOT EXISTS idx_refs_to ON refs(to_id);
