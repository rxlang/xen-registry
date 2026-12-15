-- 增量迁移：源哈希 / 多分类 / README / 限流计数
-- 用法: wrangler d1 execute xen-registry --remote --file=migrate-2025-12.sql
ALTER TABLE packages ADD COLUMN categories_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE packages ADD COLUMN readme TEXT NOT NULL DEFAULT '';
ALTER TABLE versions ADD COLUMN source_hash TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT PRIMARY KEY,
  n INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
