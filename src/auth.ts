import type { Context } from 'hono'
import type { Env, JwtClaims } from './types'

const enc = new TextEncoder()
const dec = new TextDecoder()
const DAY = 24 * 60 * 60
const COOKIE = 'xen_session'

function b64url(input: ArrayBuffer | Uint8Array | string | object): string {
  const raw = typeof input === 'object' && !(input instanceof Uint8Array) && !(input instanceof ArrayBuffer)
    ? JSON.stringify(input) : input as ArrayBuffer | Uint8Array | string
  const bytes = typeof raw === 'string' ? enc.encode(raw)
    : raw instanceof Uint8Array ? raw : new Uint8Array(raw)
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}
function fromB64url(s: string): Uint8Array {
  const b = atob(s.replace(/-/g, '+').replace(/_/g, '/'))
  const out = new Uint8Array(b.length)
  for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i)
  return out
}
async function hmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify'])
}

export async function signJwt(claims: JwtClaims, secret: string): Promise<string> {
  const head = b64url({ alg: 'HS256', typ: 'JWT' })
  const body = b64url(claims)
  const sig = b64url(await crypto.subtle.sign('HMAC', await hmacKey(secret), enc.encode(`${head}.${body}`)))
  return `${head}.${body}.${sig}`
}
export async function verifyJwt(token: string, secret: string): Promise<JwtClaims | null> {
  const parts = token.split('.')
  if (parts.length !== 3) return null
  const [h, b, s] = parts
  try {
    const ok = await crypto.subtle.verify('HMAC', await hmacKey(secret), fromB64url(s), enc.encode(`${h}.${b}`))
    if (!ok) return null
    const claims = JSON.parse(dec.decode(fromB64url(b))) as JwtClaims
    if (!claims.exp || claims.exp < Math.floor(Date.now() / 1000)) return null
    if (!Array.isArray(claims.scopes)) return null
    return claims
  } catch { return null }
}

export function parseCookie(cookie: string | undefined, name: string): string | null {
  if (!cookie) return null
  for (const part of cookie.split(';')) {
    const [k, ...v] = part.trim().split('=')
    if (k === name) return v.join('=')
  }
  return null
}
type Ctx = Context<{ Bindings: Env }>

export async function session(c: Ctx): Promise<JwtClaims | null> {
  const token = parseCookie(c.req.header('Cookie'), COOKIE)
  if (!token) return null
  return verifyJwt(token, c.env.JWT_SECRET)
}

/** 线上跨子域共享（api. <-> registry.），本地 localhost 不设 Domain */
function domainAttr(c: Ctx): string {
  const host = (c.req.header('Host') || '').split(':')[0]
  return host.endsWith('.rtcnnavext.de5.net') ? 'Domain=.rtcnnavext.de5.net; ' : ''
}
function cookieAttrs(c: Ctx, maxAge: number): string {
  return `${domainAttr(c)}HttpOnly; Secure; SameSite=None; Path=/; Max-Age=${maxAge}`
}
/** 满 24h 才重签，否则沿用旧 JWT（一天最多轮换一次） */
export async function issueOrRotate(c: Ctx, login: string, provider: 'github' | 'gitee', scopes: string[]): Promise<string> {
  const now = Math.floor(Date.now() / 1000)
  const old = await session(c)
  if (old && old.login === login && old.provider === provider && now - old.iat < DAY) {
    const token = parseCookie(c.req.header('Cookie'), COOKIE)!
    c.header('Set-Cookie', `${COOKIE}=${token}; ${cookieAttrs(c, 7 * DAY)}`)
    return token
  }
  const token = await signJwt({ login, provider, scopes, iat: now, exp: now + 7 * DAY }, c.env.JWT_SECRET)
  c.header('Set-Cookie', `${COOKIE}=${token}; ${cookieAttrs(c, 7 * DAY)}`)
  return token
}
export function clearSession(c: Ctx): void {
  c.header('Set-Cookie', `${COOKIE}=; ${cookieAttrs(c, 0)}`)
}
export function setState(c: Ctx, state: string): void {
  c.header('Set-Cookie', `xen_oauth_state=${state}; ${cookieAttrs(c, 300)}`)
}
export function readState(c: Ctx): string | null { return parseCookie(c.req.header('Cookie'), 'xen_oauth_state') }
export function clearState(c: Ctx): void {
  c.header('Set-Cookie', `xen_oauth_state=; ${cookieAttrs(c, 0)}`)
}

// ---------- OAuth ----------
const OAUTH = {
  github: {
    authorize: 'https://github.com/login/oauth/authorize',
    token: 'https://github.com/login/oauth/access_token',
    user: 'https://api.github.com/user',
    orgs: 'https://api.github.com/user/orgs',
    scope: 'read:user read:org',
  },
  gitee: {
    authorize: 'https://gitee.com/oauth/authorize',
    token: 'https://gitee.com/oauth/token',
    user: 'https://gitee.com/api/v5/user',
    orgs: 'https://gitee.com/api/v5/user/orgs', // 列出当前授权用户所属组织
    scope: 'user_info',
  },
} as const
export type Provider = keyof typeof OAUTH
export function isProvider(p: string): p is Provider { return p === 'github' || p === 'gitee' }

export function oauthWithEnv(env: Env, provider: Provider) {
  const p = OAUTH[provider]
  return {
    ...p,
    id: provider === 'github' ? env.GITHUB_CLIENT_ID : env.GITEE_CLIENT_ID,
    secret: provider === 'github' ? env.GITHUB_CLIENT_SECRET : env.GITEE_CLIENT_SECRET,
  }
}

export async function exchangeCode(cfg: ReturnType<typeof oauthWithEnv>, code: string, redirectUri: string): Promise<string | null> {
  const body = new URLSearchParams({ client_id: cfg.id, client_secret: cfg.secret, code, redirect_uri: redirectUri })
  const res = await fetch(cfg.token, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
  })
  if (!res.ok) return null
  const d = await res.json() as { access_token?: string }
  return d.access_token ?? null
}

export async function fetchProfile(provider: Provider, accessToken: string): Promise<{ login: string; avatar: string } | null> {
  const cfg = OAUTH[provider]
  const isGh = provider === 'github'
  const headers: Record<string, string> = isGh
    ? { Authorization: `Bearer ${accessToken}`, Accept: 'application/vnd.github+json', 'User-Agent': 'xen-registry' }
    : { Accept: 'application/json' }
  const url = isGh ? cfg.user : `${cfg.user}?access_token=${encodeURIComponent(accessToken)}`
  const res = await fetch(url, { headers })
  if (!res.ok) return null
  const d = await res.json() as Record<string, unknown>
  const login = String(d.login ?? d.login_name ?? '').toLowerCase()
  if (!login) return null
  return { login, avatar: String(d.avatar_url ?? d.avatar ?? '') }
}

/** 登录时算出可管理 scope：本人 login + 组织列表；失败则只给本人 */
export async function computeScopes(
  provider: Provider,
  accessToken: string,
  login: string,
  diag?: (status: number | null, body: string, error: string) => Promise<void>,
): Promise<string[]> {
  const scopes = new Set<string>([login])
  let status: number | null = null
  let body = ''
  let error = ''
  try {
    if (provider === 'github') {
      const res = await fetch(OAUTH.github.orgs, {
        headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/vnd.github+json', 'User-Agent': 'xen-registry' },
      })
      status = res.status
      body = await res.text()
      if (!res.ok) throw new Error(`github orgs HTTP ${res.status}`)
      const orgs = JSON.parse(body) as Array<{ login: string }>
      for (const o of orgs) if (o.login) scopes.add(o.login.toLowerCase())
    } else {
      // Gitee：access_token 走 query（API v5 惯例），返回 Group[] 含 path/login/name
      const url = `${OAUTH.gitee.orgs}?access_token=${encodeURIComponent(accessToken)}&per_page=100`
      const res = await fetch(url, { headers: { Accept: 'application/json' } })
      status = res.status
      body = await res.text()
      if (!res.ok) throw new Error(`gitee orgs HTTP ${res.status}`)
      const orgs = JSON.parse(body) as Array<{ path?: string; login?: string; name?: string }>
      for (const o of orgs) {
        const slug = o.path || o.login || o.name
        if (slug) scopes.add(slug.toLowerCase())
      }
    }
  } catch (e) {
    error = String(e)
    console.warn('computeScopes: org list failed', provider, error)
  }
  if (diag) {
    try { await diag(status, body.slice(0, 2000), error) } catch { /* 诊断失败不影响登录 */ }
  }
  return [...scopes]
}
