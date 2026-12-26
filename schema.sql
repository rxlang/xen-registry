-- xen registry D1 schema，与 docs/REGISTRY_PROTOCOL.md §5 严格对齐
CREATE TABLE IF NOT EXISTS packages (
  scope       TEXT NOT NULL,
  name        TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  tags_json   TEXT NOT NULL DEFAULT '[]',
  categories_json TEXT NOT NULL DEFAULT '[]',  -- 多分类（web ui 过滤）
  readme      TEXT NOT NULL DEFAULT '',        -- publish.README.md 渲染文本
  license     TEXT,
  repository  TEXT,
  svg         TEXT NOT NULL DEFAULT '',      -- 包图标名（boxicons 名称，如 bx-package / bxl-github；空则显示字母块）
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL,
  PRIMARY KEY (scope, name)
);

CREATE TABLE IF NOT EXISTS versions (
  scope        TEXT NOT NULL,
  name         TEXT NOT NULL,
  version      TEXT NOT NULL,
  deps_json    TEXT NOT NULL DEFAULT '{}',
  sha256       TEXT NOT NULL,
  source_hash  TEXT NOT NULL DEFAULT '',  -- 可下载源集合指纹，供 CLI 本地缓存比对
  size         INTEGER NOT NULL,
  urls_json    TEXT NOT NULL,
  published_at TEXT NOT NULL,
  PRIMARY KEY (scope, name, version),
  FOREIGN KEY (scope, name) REFERENCES packages(scope, name)
);

CREATE TABLE IF NOT EXISTS tokens (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  scope       TEXT NOT NULL,
  owner_login TEXT NOT NULL,
  provider    TEXT NOT NULL,
  token_hash  TEXT NOT NULL UNIQUE,
  token_prefix TEXT NOT NULL DEFAULT '',  -- 真实 token 前缀（如 xr_ab12cd34），仅展示用
  description TEXT,
  created_at  TEXT NOT NULL,
  revoked     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS tombstones (
  scope      TEXT NOT NULL,
  name       TEXT NOT NULL,
  version    TEXT NOT NULL,
  deleted_at TEXT NOT NULL,
  PRIMARY KEY (scope, name, version)
);

-- 429 限流计数（60s 滑动窗口桶，键= bucket:ip:minute）
CREATE TABLE IF NOT EXISTS rate_limits (
  key        TEXT PRIMARY KEY,
  n          INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_search ON packages(description);
CREATE INDEX IF NOT EXISTS idx_versions_lookup ON versions(scope, name, published_at);
CREATE INDEX IF NOT EXISTS idx_tokens_owner ON tokens(owner_login, provider, revoked);
CREATE INDEX IF NOT EXISTS idx_tombstones_expiry ON tombstones(deleted_at);

-- OAuth 诊断：记录每次登录时组织列表拉取的真实结果（临时排障用，可随时清）
CREATE TABLE IF NOT EXISTS oauth_diag (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  login       TEXT NOT NULL,
  provider    TEXT NOT NULL,
  org_status  INTEGER,
  org_body    TEXT,
  error       TEXT,
  token_scopes TEXT,
  created_at  TEXT NOT NULL
);
