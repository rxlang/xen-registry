-- tokens 增加可读的 token 前缀列（仅展示用，与 token_hash 无关）
ALTER TABLE tokens ADD COLUMN token_prefix TEXT NOT NULL DEFAULT '';
