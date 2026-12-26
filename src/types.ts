export interface Env {
  DB: D1Database
  JWT_SECRET: string
  GITHUB_CLIENT_ID: string
  GITHUB_CLIENT_SECRET: string
  GITEE_CLIENT_ID: string
  GITEE_CLIENT_SECRET: string
  REGISTRY_PROTOCOL: string
  SERVER_VERSION: string
  FRONTEND_URL: string
}

export interface PackageRow {
  scope: string
  name: string
  description: string
  tags_json: string
  categories_json: string
  readme: string
  license: string | null
  repository: string | null
  svg?: string
  created_at: string
  updated_at: string
}

export interface VersionRow {
  scope: string
  name: string
  version: string
  deps_json: string
  sha256: string
  source_hash: string
  size: number
  urls_json: string
  published_at: string
}

export interface TokenRow {
  id: number
  scope: string
  owner_login: string
  provider: string
  token_hash: string
  token_prefix?: string | null
  description: string | null
  created_at: string
  revoked: number
}

export interface TombstoneRow {
  scope: string
  name: string
  version: string
  deleted_at: string
}

export interface UrlEntry {
  platform: string
  url: string
}

export interface JwtClaims {
  login: string
  provider: 'github' | 'gitee'
  /** 该用户可管理的 scope 列表（登录时算出，含本人 login + 组织） */
  scopes: string[]
  iat: number
  exp: number
}
