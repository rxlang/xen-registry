import { Hono } from 'hono'
import type { Context } from 'hono'
import { cors } from 'hono/cors'
import type { Env, PackageRow, VersionRow, TokenRow, TombstoneRow, UrlEntry, JwtClaims } from './types'
import { SVG_ICON_NAMES, SVG_ICON_SET, SVG_SOURCE, svgSetOf } from './icons'
import {
  session, issueOrRotate, clearSession, setState, readState, clearState,
  isProvider, oauthWithEnv, exchangeCode, fetchProfile, computeScopes,
} from './auth'

const app = new Hono<{ Bindings: Env }>()

// 前端 fetch 带 credentials:'include'（跨子域会话），浏览器禁止 ACAO=* 搭配凭证，
// 因此必须回显具体 origin，并显式允许凭证。
const CORS_ALLOW = [
  'https://registry.rtcnnavext.de5.net',
  'http://localhost:5173',
  'http://127.0.0.1:5173',
]
app.use('*', cors({
  origin: (origin) => (CORS_ALLOW.includes(origin) ? origin : CORS_ALLOW[0]),
  allowMethods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
  allowHeaders: ['Content-Type', 'Authorization'],
  credentials: true,
}))

const nowIso = () => new Date().toISOString()
const err = (c: Context<{ Bindings: Env }>, status: number, code: string, message: string) =>
  c.json({ error: { code, message } }, status as 400)

function fail(c: Context<{ Bindings: Env }>, e: unknown) {
  console.error(e)
  return err(c, 500, 'internal_error', '服务内部错误')
}

// ---------- 校验工具 ----------
const IDENT = /^[a-z0-9][a-z0-9._-]{0,63}$/
const SEMVER = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[\w.-]+)?(?:\+[\w.-]+)?$/
const SHA256 = /^[0-9a-fA-F]{64}$/
const CATEGORY = /^[a-z0-9][a-z0-9._+\-]{0,31}$/
const CACHE_TTL = 30           // 公开读边缘缓存秒数
const MAX_README = 200 * 1024  // README 文本上限
const RATE_READ = 180          // 读接口：次/分钟/IP
const RATE_WRITE = 20          // 写接口（publish）：次/分钟/IP
const ALLOWED_HOSTS = [
  'github.com', 'githubusercontent.com', 'github.io',
  'gitee.com', 'giteeusercontent.com', 'gitee.io',
]
function hostAllowed(raw: string): boolean {
  try {
    const u = new URL(raw)
    if (!['https:', 'http:'].includes(u.protocol)) return false
    const h = u.hostname.toLowerCase().replace(/:\d+$/, '')
    return ALLOWED_HOSTS.some(root => h === root || h.endsWith(`.${root}`))
  } catch { return false }
}
function parseJson<T>(s: string, fallback: T): T {
  try { return JSON.parse(s) as T } catch { return fallback }
}
function parseCategories(raw: unknown): string[] {
  if (!Array.isArray(raw)) return []
  const out: string[] = []
  for (const c of raw) {
    if (typeof c === 'string' && CATEGORY.test(c) && !out.includes(c)) out.push(c)
    if (out.length >= 16) break
  }
  return out
}

// ---------- 429 限流（D1 计数，按 IP + 桶，60s 窗口）----------
// 计数器落 D1 以支持多 isolate；失败时 fail-open（不阻断正常请求）。
async function rateLimit(c: Context<{ Bindings: Env }>, bucket: string, limit: number): Promise<Response | null> {
  const cfIp = c.req.header('CF-Connecting-IP')
  const xff = c.req.header('X-Forwarded-For')?.split(',')[0]?.trim()
  const ip = cfIp || xff || 'unknown'
  const win = Math.floor(Date.now() / 60000)
  const key = `${bucket}:${ip}:${win}`
  try {
    const row = await c.env.DB.prepare('SELECT n FROM rate_limits WHERE key=?').bind(key).first<{ n: number }>()
    const n = (row?.n ?? 0) + 1
    await c.env.DB.prepare(
      'INSERT INTO rate_limits (key,n,updated_at) VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET n=excluded.n,updated_at=excluded.updated_at'
    ).bind(key, n, nowIso()).run()
    if (n > limit) {
      const res = err(c, 429, 'rate_limited', '请求过于频繁，请稍后重试')
      res.headers.set('Retry-After', '60')
      res.headers.set('X-RateLimit-Limit', String(limit))
      res.headers.set('X-RateLimit-Remaining', '0')
      return res
    }
    c.header('X-RateLimit-Limit', String(limit))
    c.header('X-RateLimit-Remaining', String(Math.max(0, limit - n)))
  } catch { /* DB 不可用时 fail-open */ }
  return null
}

// ---------- 公开读响应缓存（浏览器/CDN 用 ETag + Cache-Control）----------
async function cachedJson(c: Context<{ Bindings: Env }>, build: () => Promise<unknown>, notFoundMsg?: string): Promise<Response> {
  const data = await build()
  if (data === null && notFoundMsg) return err(c, 404, 'not_found', notFoundMsg)
  const body = JSON.stringify(data)
  const etag = '"' + await sha256(body) + '"'
  c.header('Cache-Control', `public, max-age=${CACHE_TTL}`)
  c.header('ETag', etag)
  if (c.req.header('If-None-Match') === etag) return new Response(null, { status: 304 })
  return c.json(data)
}

// ---------- 源哈希：urls 指纹，CLI 本地缓存对比用（与二进制 sha256 解耦）----------
async function computeSourceHash(urls: UrlEntry[]): Promise<string> {
  const canonical = JSON.stringify(urls.map(u => ({ platform: u.platform, url: u.url }))
    .sort((a, b) => (a.platform + a.url).localeCompare(b.platform + b.url)))
  return sha256(canonical)
}

// ---------- token 鉴权（CLI / CI）----------
async function authToken(c: Context<{ Bindings: Env }>): Promise<{ row: TokenRow } | null> {
  const header = c.req.header('Authorization') || ''
  const m = header.match(/^Bearer\s+(xr_[A-Za-z0-9]+)$/i)
  if (!m) return null
  const hash = await sha256(m[1])
  const row = await c.env.DB.prepare('SELECT * FROM tokens WHERE token_hash = ? AND revoked = 0').bind(hash).first<TokenRow>()
  return row ? { row } : null
}
async function sha256(s: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s))
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('')
}

// ---------- 会话鉴权 + scope 权限 ----------
async function requireSession(c: Context<{ Bindings: Env }>): Promise<JwtClaims | null> {
  const claims = await session(c)
  if (!claims) { err(c, 401, 'unauthorized', '需要登录'); return null }
  return claims
}
function canManage(claims: JwtClaims, scope: string): boolean {
  return claims.scopes.includes(scope)
}

// ============================================================
// 公开读
// ============================================================
app.get('/v1/meta', async c => {
  const rl_read = await rateLimit(c, 'read', RATE_READ)
  if (rl_read) return rl_read
  return cachedJson(c, async () => ({
    protocol: c.env.REGISTRY_PROTOCOL || '1.0.0',
    server: c.env.SERVER_VERSION || 'xen-registry/1.0.0',
    package_count: (await c.env.DB.prepare('SELECT COUNT(*) AS n FROM packages').first<{ n: number }>())?.n ?? 0,
    version_count: (await c.env.DB.prepare('SELECT COUNT(*) AS n FROM versions').first<{ n: number }>())?.n ?? 0,
    capabilities: { source_hash: true, categories: true, readme: true, history: true, svg: true, cache_ttl: CACHE_TTL },
  }))
})

app.get('/v1/search', async c => {
  const rl_read = await rateLimit(c, 'read', RATE_READ)
  if (rl_read) return rl_read
  const q = (c.req.query('q') || '').trim()
  const category = (c.req.query('category') || '').trim()
  const limit = Math.min(Math.max(parseInt(c.req.query('limit') || '20', 10) || 20, 1), 100)
  const offset = Math.max(parseInt(c.req.query('offset') || '0', 10) || 0, 0)
  // LIKE 扫 scope/name/description；tags_json / categories_json 也纳入
  const like = `%${q}%`
  const clauses: string[] = []
  const binds: string[] = []
  if (q) {
    clauses.push('(scope LIKE ? OR name LIKE ? OR description LIKE ? OR tags_json LIKE ? OR categories_json LIKE ?)')
    binds.push(like, like, like, like, like)
  }
  if (category && CATEGORY.test(category)) {
    clauses.push('categories_json LIKE ?')
    binds.push(`%"${category}"%`)
  }
  const where = clauses.length ? 'WHERE ' + clauses.join(' AND ') : ''
  return cachedJson(c, async () => {
    const total = (await c.env.DB.prepare(`SELECT COUNT(*) AS n FROM packages ${where}`).bind(...binds).first<{ n: number }>())?.n ?? 0
    const selectCols = 'scope, name, description, tags_json, categories_json, svg'
    let rows: { results: Pick<PackageRow, 'scope' | 'name' | 'description' | 'tags_json' | 'categories_json' | 'svg'>[] }
    try {
      rows = await c.env.DB.prepare(
        `SELECT ${selectCols} FROM packages ${where} ORDER BY updated_at DESC LIMIT ? OFFSET ?`
      ).bind(...binds, limit, offset).all<Pick<PackageRow, 'scope' | 'name' | 'description' | 'tags_json' | 'categories_json' | 'svg'>>()
    } catch {
      const fallback = await c.env.DB.prepare(
        `SELECT scope, name, description, tags_json, categories_json FROM packages ${where} ORDER BY updated_at DESC LIMIT ? OFFSET ?`
      ).bind(...binds, limit, offset).all<Pick<PackageRow, 'scope' | 'name' | 'description' | 'tags_json' | 'categories_json'>>()
      rows = { results: fallback.results.map(r => ({ ...r, svg: '' })) }
    }
    const items = await Promise.all(rows.results.map(async r => ({
      scope: r.scope, name: r.name, description: r.description,
      svg: r.svg || '',
      tags: parseJson<string[]>(r.tags_json, []),
      categories: parseJson<string[]>(r.categories_json, []),
      latest: (await c.env.DB.prepare('SELECT version FROM versions WHERE scope=? AND name=? ORDER BY published_at DESC LIMIT 1').bind(r.scope, r.name).first<{ version: string }>())?.version ?? '',
    })))
    return { total, items }
  })
})

// 全站分类清单（供 Web UI 分类过滤栏）
app.get('/v1/categories', async c => {
  const rl_read = await rateLimit(c, 'read', RATE_READ)
  if (rl_read) return rl_read
  return cachedJson(c, async () => {
    const rows = await c.env.DB.prepare('SELECT categories_json FROM packages').all<{ categories_json: string }>()
    const counts = new Map<string, number>()
    for (const r of rows.results) for (const cat of parseJson<string[]>(r.categories_json, [])) {
      counts.set(cat, (counts.get(cat) ?? 0) + 1)
    }
    return { items: [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .map(([name, count]) => ({ name, count })) }
  })
})

app.get('/v1/pkgs/:scope/:name', async c => {
  const rl_read = await rateLimit(c, 'read', RATE_READ)
  if (rl_read) return rl_read
  const { scope, name } = c.req.param()
  return cachedJson(c, async () => {
    const p = await c.env.DB.prepare('SELECT * FROM packages WHERE scope=? AND name=?').bind(scope, name).first<PackageRow>()
    if (!p) return null
    const vs = await c.env.DB.prepare('SELECT version FROM versions WHERE scope=? AND name=? ORDER BY published_at ASC').bind(scope, name).all<{ version: string }>()
    return {
      scope: p.scope, name: p.name, description: p.description,
      svg: p.svg || '',
      tags: parseJson<string[]>(p.tags_json, []),
      categories: parseJson<string[]>(p.categories_json, []),
      readme: p.readme || '', license: p.license, repository: p.repository,
      created_at: p.created_at, updated_at: p.updated_at,
      versions: vs.results.map(v => v.version),
    }
  }, '包不存在')
})

// 版本历史时间线（历史详情页一次取全，避免 N+1）
app.get('/v1/pkgs/:scope/:name/history', async c => {
  const rl_read = await rateLimit(c, 'read', RATE_READ)
  if (rl_read) return rl_read
  const { scope, name } = c.req.param()
  return cachedJson(c, async () => {
    const rows = await c.env.DB.prepare(
      'SELECT version,deps_json,sha256,source_hash,size,urls_json,published_at FROM versions WHERE scope=? AND name=? ORDER BY published_at DESC'
    ).bind(scope, name).all<VersionRow>()
    return { items: rows.results.map(v => ({
      version: v.version,
      deps: parseJson<Record<string, string>>(v.deps_json, {}),
      sha256: v.sha256, source_hash: v.source_hash, size: v.size,
      urls: parseJson<UrlEntry[]>(v.urls_json, []),
      published_at: v.published_at,
    })) }
  })
})

app.get('/v1/pkgs/:scope/:name/:ver', async c => {
  const rl_read = await rateLimit(c, 'read', RATE_READ)
  if (rl_read) return rl_read
  const { scope, name, ver } = c.req.param()
  return cachedJson(c, async () => {
    const v = await c.env.DB.prepare('SELECT * FROM versions WHERE scope=? AND name=? AND version=?').bind(scope, name, ver).first<VersionRow>()
    if (!v) return null
    return {
      scope: v.scope, name: v.name, version: v.version,
      deps: parseJson<Record<string, string>>(v.deps_json, {}),
      sha256: v.sha256, source_hash: v.source_hash, size: v.size,
      urls: parseJson<UrlEntry[]>(v.urls_json, []),
      published_at: v.published_at,
    }
  }, '版本不存在')
})

// 可选包图标清单（来源：前端 boxicons npm 包 svg/ 目录，构建期生成静态列表）
const SVG_Q_ALIAS: Record<string, string[]> = {
  'cpu': ['chip', 'microchip'],
  '芯片': ['chip'],
  '锁': ['lock'],
  '加密': ['shield', 'lock'],
  '安全': ['shield'],
  '网络': ['network', 'globe', 'wifi'],
  '终端': ['terminal'],
  '代码': ['code'],
  '包': ['package', 'cube', 'box'],
  '盒子': ['box', 'cube', 'package'],
  '云': ['cloud'],
  '闪电': ['bolt'],
  '传输': ['transfer'],
  '地球': ['globe'],
  '书': ['book'],
  '文件': ['file', 'folder'],
}
function matchSvgQuery(name: string, q: string): boolean {
  if (!q) return true
  const query = q.toLowerCase().replace(/\.svg$/, '').replace(/^bx(?:s|l)?-?/, '')
  if (name.toLowerCase().includes(q.toLowerCase())) return true
  const bare = name.replace(/^bx[s|l]?-/, '')
  if (query && bare.includes(query)) return true
  const terms = SVG_Q_ALIAS[q] || SVG_Q_ALIAS[query] || []
  return terms.some(t => bare.includes(t))
}
function normalizeSvgInput(v: unknown): string | null {
  if (typeof v !== 'string') return null
  let s = v.trim()
  if (s === '') return ''
  s = s.replace(/\.svg$/i, '')
  // 兼容传入 'bx bx-package' 这种 class 写法
  const m = s.match(/(?:^|\s)(bx(?:s|l)?-[a-z0-9-]+)(?:\s|$)/)
  if (m) s = m[1]
  return SVG_ICON_SET.has(s) ? s : null
}
const handleSvgList = async (c: Context<{ Bindings: Env }>) => {
  const rl_read = await rateLimit(c, 'read', RATE_READ)
  if (rl_read) return rl_read
  const q = (c.req.query('q') || '').trim()
  const set = (c.req.query('set') || '').trim()
  const validSet = set === 'logos' || set === 'regular' || set === 'solid'
  return cachedJson(c, async () => {
    const items = SVG_ICON_NAMES.filter(n =>
      (!validSet || svgSetOf(n) === set) && matchSvgQuery(n, q)
    )
    return { source: SVG_SOURCE, total: items.length, items }
  })
}
app.get('/v1/svgs', handleSvgList)
app.get('/v1/icons', handleSvgList)

// ============================================================
// 发布
// ============================================================
app.post('/v1/publish', async c => {
  const rl_write = await rateLimit(c, 'write', RATE_WRITE)
  if (rl_write) return rl_write
  let b: any
  try { b = await c.req.json() } catch { return err(c, 422, 'invalid_body', '请求体不是合法 JSON') }

  // 1. token
  const auth = await authToken(c)
  if (!auth) return err(c, 401, 'unauthorized', 'XR_TOKEN 缺失或无效')

  // 2. 基本字段
  const { scope, name, version } = b
  if (typeof scope !== 'string' || !IDENT.test(scope) ||
      typeof name !== 'string' || !IDENT.test(name) ||
      typeof version !== 'string' || !SEMVER.test(version)) {
    return err(c, 400, 'invalid_identifier', 'scope/name/version 非法')
  }
  // scope 与 token 绑定一致
  if (auth.row.scope !== scope) return err(c, 403, 'scope_mismatch', 'token 所属 scope 与发布 scope 不符')

  const force = b.force === true
  const republish = b.republish === true
  if (force && republish) return err(c, 422, 'invalid_body', 'force 与 republish 互斥')

  // 3. urls 域名校验
  const urls = b.urls
  if (!Array.isArray(urls) || urls.length === 0 || urls.some((u: any) =>
      !u || typeof u.platform !== 'string' || typeof u.url !== 'string' || !hostAllowed(u.url))) {
    return err(c, 400, 'url_not_allowed', 'tarball URL 域名不在允许范围')
  }
  if (typeof b.sha256 !== 'string' || !SHA256.test(b.sha256)) return err(c, 400, 'invalid_sha256', '摘要需 64 位 hex')
  if (typeof b.size !== 'number' || b.size < 0) return err(c, 422, 'invalid_body', 'size 非法')

  // 3b. 分类 + README（可空，Web UI 展示用）
  const categories = parseCategories(b.categories)
  if (typeof b.readme === 'string' && b.readme.length > MAX_README) {
    return err(c, 413, 'readme_too_large', `README 超过 ${MAX_README} 字节`)
  }
  const readme = typeof b.readme === 'string' ? b.readme : ''
  // 源哈希：urls 指纹，供 CLI 本地缓存比对；发布端可显式给出，否则服务端算
  const sourceHash = (typeof b.source_hash === 'string' && SHA256.test(b.source_hash))
    ? b.source_hash : await computeSourceHash(urls)

  // 4. tombstone 冷却
  const tb = await c.env.DB.prepare('SELECT * FROM tombstones WHERE scope=? AND name=? AND (version=? OR version=?)')
    .bind(scope, name, version, '*').first<TombstoneRow>()
  if (tb && Date.now() - Date.parse(tb.deleted_at) < 24 * 60 * 60 * 1000) {
    return err(c, 409, 'tombstone_active', '删除后 24 小时冷却期内不可重发')
  }

  // 5. 版本冲突
  const existing = await c.env.DB.prepare('SELECT * FROM versions WHERE scope=? AND name=? AND version=?')
    .bind(scope, name, version).first<VersionRow>()
  const depsJson = JSON.stringify(b.deps && typeof b.deps === 'object' ? b.deps : {})
  let mode: 'insert' | 'replace' | 'force' = 'insert'
  if (existing) {
    if (republish) {
      mode = 'replace'
    } else if (force) {
      // 只改非二进制字段；二进制必须一致
      if (existing.sha256 !== b.sha256 || existing.size !== b.size ||
          JSON.stringify(parseJson(existing.urls_json, [])) !== JSON.stringify(urls)) {
        return err(c, 409, 'binary_immutable', 'force 不可变更 sha256/size/urls，须改用 republish')
      }
      mode = 'force'
    } else {
      return err(c, 409, 'version_exists', '同版本已存在')
    }
  }

  // 6. 写 packages（不存在则建，存在则更新非二进制字段；图标未显式传时保留原设置）
  const ts = nowIso()
  const publishSvg = normalizeSvgInput(b.svg) || ''
  await c.env.DB.prepare(`
    INSERT INTO packages (scope,name,description,tags_json,categories_json,readme,license,repository,svg,created_at,updated_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?)
    ON CONFLICT(scope,name) DO UPDATE SET
      description=excluded.description, tags_json=excluded.tags_json,
      categories_json=excluded.categories_json, readme=excluded.readme,
      license=excluded.license, repository=excluded.repository, updated_at=excluded.updated_at,
      svg=CASE WHEN excluded.svg <> '' THEN excluded.svg ELSE packages.svg END
  `).bind(
    scope, name, String(b.description ?? ''), JSON.stringify(Array.isArray(b.tags) ? b.tags : []),
    JSON.stringify(categories), readme,
    b.license ?? null, b.repository ?? null, publishSvg, ts, ts,
  ).run()

  if (mode === 'force') {
    // 只更新非二进制字段：deps_json / source_hash（urls 派生，与二进制一致时不变），published_at 不动
    await c.env.DB.prepare('UPDATE versions SET deps_json=?, source_hash=? WHERE scope=? AND name=? AND version=?')
      .bind(depsJson, sourceHash, scope, name, version).run()
  } else if (mode === 'replace') {
    // republish：整版本替换（二进制 + 元信息都允许改）
    await c.env.DB.prepare(`
      UPDATE versions SET deps_json=?, sha256=?, source_hash=?, size=?, urls_json=?, published_at=?
      WHERE scope=? AND name=? AND version=?
    `).bind(depsJson, b.sha256, sourceHash, b.size, JSON.stringify(urls), ts, scope, name, version).run()
  } else {
    await c.env.DB.prepare(`
      INSERT INTO versions (scope,name,version,deps_json,sha256,source_hash,size,urls_json,published_at)
      VALUES (?,?,?,?,?,?,?,?,?)
    `).bind(scope, name, version, depsJson, b.sha256, sourceHash, b.size, JSON.stringify(urls), ts).run()
  }

  // 清理已过期墓碑
  await c.env.DB.prepare('DELETE FROM tombstones WHERE deleted_at < ?').bind(new Date(Date.now() - 24 * 3600 * 1000).toISOString()).run()

  return c.json({ scope, name, version, url: `/v1/pkgs/${scope}/${name}/${version}` }, 201)
})

// ============================================================
// OAuth 会话
// ============================================================
app.get('/v1/auth/login', async c => {
  const provider = c.req.query('provider') || ''
  if (!isProvider(provider)) return err(c, 400, 'invalid_provider', '仅支持 github/gitee')
  const cfg = oauthWithEnv(c.env, provider)
  if (!cfg.id || !cfg.secret) return err(c, 500, 'internal_error', `${provider} OAuth 未配置`)
  const state = crypto.randomUUID()
  setState(c, state)
  const url = new URL(cfg.authorize)
  url.searchParams.set('client_id', cfg.id)
  url.searchParams.set('redirect_uri', `${c.req.url.split('/v1/')[0]}/v1/auth/callback?provider=${provider}`)
  url.searchParams.set('state', state)
  if (provider === 'github') {
    url.searchParams.set('scope', cfg.scope)
    // 强制重新授权，确保 read:org 被授予（历史授权可能缺该 scope）
    url.searchParams.set('prompt', 'consent')
  }
  return c.redirect(url.toString())
})

app.get('/v1/auth/callback', async c => {
  const provider = c.req.query('provider') || ''
  const code = c.req.query('code') || ''
  const state = c.req.query('state') || ''
  if (!isProvider(provider)) return err(c, 400, 'invalid_provider', 'provider 非法')
  if (!code || !state || state !== readState(c)) return err(c, 401, 'oauth_failed', 'state 校验失败')
  clearState(c)
  const cfg = oauthWithEnv(c.env, provider)
  const redirectUri = `${c.req.url.split('/v1/')[0]}/v1/auth/callback?provider=${provider}`
  const token = await exchangeCode(cfg, code, redirectUri)
  if (!token) return err(c, 401, 'oauth_failed', 'code 换取失败')
  const profile = await fetchProfile(provider, token)
  if (!profile) return err(c, 401, 'oauth_failed', '获取用户信息失败')
  // 读取 OAuth token 实际被授予的 scope（GitHub 在 /user 响应头 x-oauth-scopes）
  let grantedScopes = ''
  if (provider === 'github') {
    try {
      const gr = await fetch('https://api.github.com/user', {
        headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'User-Agent': 'xen-registry' },
      })
      grantedScopes = gr.headers.get('x-oauth-scopes') || ''
    } catch { /* 诊断失败不影响登录 */ }
  }
  const scopes = await computeScopes(provider, token, profile.login, async (status, body, error) => {
    await c.env.DB.prepare(
      'INSERT INTO oauth_diag (login, provider, org_status, org_body, error, token_scopes, created_at) VALUES (?,?,?,?,?,?,?)'
    ).bind(profile.login, provider, status, body, error, grantedScopes, nowIso()).run()
  })
  await issueOrRotate(c, profile.login, provider, scopes)
  return c.redirect(c.env.FRONTEND_URL || '/')
})

app.get('/v1/auth/me', async c => {
  const claims = await requireSession(c)
  if (!claims) return err(c, 401, 'unauthorized', '未登录')
  return c.json({ login: claims.login, provider: claims.provider, scopes: claims.scopes })
})

app.post('/v1/auth/logout', async c => {
  clearSession(c)
  return c.json({ ok: true })
})

// ============================================================
// token 管理
// ============================================================
app.get('/v1/tokens', async c => {
  const claims = await requireSession(c)
  if (!claims) return err(c, 401, 'unauthorized', '未登录')
  // 已撤销（revoked != 0）的 token 不再返回，避免 Dashboard 里越积越多
  const sqlBase = 'SELECT id, scope, owner_login, provider, token_hash, description, created_at, revoked'
  const where = ' WHERE owner_login=? AND provider=? AND revoked=0 ORDER BY id DESC'
  let rows: { results: TokenRow[] }
  try {
    rows = await c.env.DB.prepare(sqlBase + ', token_prefix FROM tokens' + where)
      .bind(claims.login, claims.provider).all<TokenRow>()
  } catch {
    // 兼容尚未执行 token_prefix 列迁移的环境
    rows = await c.env.DB.prepare(sqlBase + ' FROM tokens' + where)
      .bind(claims.login, claims.provider).all<TokenRow>()
  }
  return c.json(rows.results.filter(r => !r.revoked).map(r => ({
    id: r.id, scope: r.scope, provider: r.provider,
    prefix: r.token_prefix || r.token_hash.slice(0, 8),
    description: (r.description ?? '').trim(),
    created_at: r.created_at, revoked: false,
  })))
})

app.post('/v1/tokens', async c => {
  const claims = await requireSession(c)
  if (!claims) return err(c, 401, 'unauthorized', '未登录')
  let b: any
  try { b = await c.req.json() } catch { return err(c, 422, 'invalid_body', '请求体非法') }
  const scope = String(b.scope || '').trim()
  if (!IDENT.test(scope)) return err(c, 400, 'invalid_identifier', 'scope 非法')
  if (!canManage(claims, scope)) return err(c, 403, 'scope_forbidden', '无权管理该 scope')
  const description = typeof b.description === 'string' ? b.description.trim().slice(0, 120) : ''
  const raw = `xr_${crypto.randomUUID().replace(/-/g, '')}`
  const hash = await sha256(raw)
  const prefix = raw.slice(0, 11) // xr_ + 前 8 位 hex，仅用于辨认，不是 hash 片段
  const createdAt = nowIso()
  try {
    await c.env.DB.prepare(
      'INSERT INTO tokens (scope,owner_login,provider,token_hash,token_prefix,description,created_at,revoked) VALUES (?,?,?,?,?,?,?,0)'
    ).bind(scope, claims.login, claims.provider, hash, prefix, description || null, createdAt).run()
  } catch {
    await c.env.DB.prepare(
      'INSERT INTO tokens (scope,owner_login,provider,token_hash,description,created_at,revoked) VALUES (?,?,?,?,?,?,0)'
    ).bind(scope, claims.login, claims.provider, hash, description || null, createdAt).run()
  }
  return c.json({ token: raw, prefix, scope, description, created_at: createdAt }, 201)
})

app.patch('/v1/tokens/:id', async c => {
  const claims = await requireSession(c)
  if (!claims) return err(c, 401, 'unauthorized', '未登录')
  const id = parseInt(c.req.param('id'), 10)
  if (!Number.isInteger(id)) return err(c, 400, 'invalid_id', 'token id 非法')
  let b: any
  try { b = await c.req.json() } catch { return err(c, 422, 'invalid_body', '请求体非法') }
  const description = typeof b.description === 'string' ? b.description.trim().slice(0, 120) : ''
  const row = await c.env.DB.prepare('SELECT owner_login, provider, revoked FROM tokens WHERE id=?').bind(id).first<TokenRow>()
  if (!row) return err(c, 404, 'not_found', 'token 不存在')
  if (row.owner_login !== claims.login || row.provider !== claims.provider) return err(c, 403, 'scope_forbidden', '无权操作该 token')
  await c.env.DB.prepare('UPDATE tokens SET description=? WHERE id=?').bind(description || null, id).run()
  return c.json({ ok: true, description })
})

app.delete('/v1/tokens/:id', async c => {
  const claims = await requireSession(c)
  if (!claims) return err(c, 401, 'unauthorized', '未登录')
  const id = parseInt(c.req.param('id'), 10)
  const row = await c.env.DB.prepare('SELECT owner_login, provider FROM tokens WHERE id=?').bind(id).first<TokenRow>()
  if (!row) return err(c, 404, 'not_found', 'token 不存在')
  if (row.owner_login !== claims.login || row.provider !== claims.provider) return err(c, 403, 'scope_forbidden', '无权操作该 token')
  // 撤销同时从默认列表永久隐藏；如希望物理清理已撤销行，也可直接 DELETE（保留 revoked=1 作审计）
  await c.env.DB.prepare('UPDATE tokens SET revoked=1 WHERE id=?').bind(id).run()
  return c.json({ ok: true })
})

// ============================================================
// 包管理（删除 + 我的包）
// ============================================================
app.get('/v1/me/pkgs', async c => {
  const claims = await requireSession(c)
  if (!claims) return err(c, 401, 'unauthorized', '未登录')
  if (!claims.scopes.length) return c.json({ items: [] })
  const placeholders = claims.scopes.map(() => '?').join(',')
  let rows: { results: Pick<PackageRow, 'scope' | 'name' | 'description' | 'updated_at' | 'svg'>[] }
  try {
    rows = await c.env.DB.prepare(
      `SELECT scope, name, description, svg, updated_at FROM packages WHERE scope IN (${placeholders}) ORDER BY updated_at DESC`
    ).bind(...claims.scopes).all<Pick<PackageRow, 'scope' | 'name' | 'description' | 'updated_at' | 'svg'>>()
  } catch {
    const fallback = await c.env.DB.prepare(
      `SELECT scope, name, description, updated_at FROM packages WHERE scope IN (${placeholders}) ORDER BY updated_at DESC`
    ).bind(...claims.scopes).all<Pick<PackageRow, 'scope' | 'name' | 'description' | 'updated_at'>>()
    rows = { results: fallback.results.map(r => ({ ...r, svg: '' })) }
  }
  const items = await Promise.all(rows.results.map(async p => ({
    ...p,
    svg: p.svg || '',
    versions: (await c.env.DB.prepare('SELECT COUNT(*) AS n FROM versions WHERE scope=? AND name=?').bind(p.scope, p.name).first<{ n: number }>())?.n ?? 0,
  })))
  return c.json({ items })
})

async function authorizeManage(c: Context<{ Bindings: Env }>, scope: string): Promise<boolean> {
  const claims = await session(c)
  if (claims) return canManage(claims, scope)
  const auth = await authToken(c)
  return !!auth && auth.row.scope === scope
}

// 设置/清空包图标（svg 名必须来自 /v1/svgs；空字符串恢复默认字母块）
app.patch('/v1/pkgs/:scope/:name', async c => {
  const { scope, name } = c.req.param()
  if (!IDENT.test(scope) || !IDENT.test(name)) return err(c, 400, 'invalid_identifier', 'scope/name 非法')
  const claims = await session(c)
  const tokenAuth = claims ? null : await authToken(c)
  if (!claims && !tokenAuth) return err(c, 401, 'unauthorized', '需要登录或携带该 scope 的 token')
  const allowed = claims ? canManage(claims, scope) : tokenAuth!.row.scope === scope
  if (!allowed) return err(c, 403, 'scope_forbidden', '无权管理该 scope')
  let b: any
  try { b = await c.req.json() } catch { return err(c, 422, 'invalid_body', '请求体不是合法 JSON') }
  const svg = normalizeSvgInput(b.svg)
  if (svg === null) return err(c, 400, 'invalid_svg', '未知 svg 图标名，请从 GET /v1/svgs 返回的列表里挑')
  const p = await c.env.DB.prepare('SELECT name FROM packages WHERE scope=? AND name=?').bind(scope, name).first()
  if (!p) return err(c, 404, 'not_found', '包不存在')
  // 不动 updated_at，避免单纯换图标把包顶到搜索最前
  await c.env.DB.prepare('UPDATE packages SET svg=? WHERE scope=? AND name=?').bind(svg, scope, name).run()
  return c.json({ ok: true, scope, name, svg })
})

app.delete('/v1/pkgs/:scope/:name/:ver', async c => {
  const { scope, name, ver } = c.req.param()
  if (!(await authorizeManage(c, scope))) return err(c, 403, 'scope_forbidden', '无权删除该包')
  const v = await c.env.DB.prepare('SELECT version FROM versions WHERE scope=? AND name=? AND version=?').bind(scope, name, ver).first()
  if (!v) return err(c, 404, 'not_found', '版本不存在')
  const ts = nowIso()
  await c.env.DB.prepare('DELETE FROM versions WHERE scope=? AND name=? AND version=?').bind(scope, name, ver).run()
  await c.env.DB.prepare('INSERT OR REPLACE INTO tombstones (scope,name,version,deleted_at) VALUES (?,?,?,?)').bind(scope, name, ver, ts).run()
  // 若整包已无版本，删 packages 行并写整包墓碑
  const cnt = (await c.env.DB.prepare('SELECT COUNT(*) AS n FROM versions WHERE scope=? AND name=?').bind(scope, name).first<{ n: number }>())?.n ?? 0
  if (cnt === 0) {
    await c.env.DB.prepare('DELETE FROM packages WHERE scope=? AND name=?').bind(scope, name).run()
    await c.env.DB.prepare('INSERT OR REPLACE INTO tombstones (scope,name,version,deleted_at) VALUES (?,?,?,?)').bind(scope, name, '*', ts).run()
  }
  return c.json({ ok: true })
})

app.delete('/v1/pkgs/:scope/:name', async c => {
  const { scope, name } = c.req.param()
  if (!(await authorizeManage(c, scope))) return err(c, 403, 'scope_forbidden', '无权删除该包')
  const p = await c.env.DB.prepare('SELECT name FROM packages WHERE scope=? AND name=?').bind(scope, name).first()
  if (!p) return err(c, 404, 'not_found', '包不存在')
  const ts = nowIso()
  await c.env.DB.prepare('DELETE FROM versions WHERE scope=? AND name=?').bind(scope, name).run()
  await c.env.DB.prepare('DELETE FROM packages WHERE scope=? AND name=?').bind(scope, name).run()
  await c.env.DB.prepare('INSERT OR REPLACE INTO tombstones (scope,name,version,deleted_at) VALUES (?,?,?,?)').bind(scope, name, '*', ts).run()
  return c.json({ ok: true })
})

app.onError((e, c) => fail(c, e))
app.notFound(c => err(c, 404, 'not_found', '端点不存在'))

export default app
