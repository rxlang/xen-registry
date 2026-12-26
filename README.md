# xen-registry · Server

[x-lang](https://github.com/rxlang/x-lang) 官方包注册中心的 **Cloudflare Workers API**，实现 [Registry 协议](https://rxlang.github.io/registry/) §4 的全部端点。前端见 [xen-registry-web](https://github.com/rxlang/xen-registry-web)。

## 在线服务

| 资源 | 地址 |
|------|------|
| API | `https://api.rtcnnavext.de5.net` |
| Web UI | `https://registry.rtcnnavext.de5.net` |
| 协议文档 | `https://rxlang.github.io/registry/` |

## 技术栈

- **运行时**：Cloudflare Workers + D1（SQLite）
- **框架**：Hono 4（TypeScript，`nodejs_compat`）
- **鉴权**：GitHub / Gitee OAuth（Web UI）+ JWT（7 天轮换、跨子域 cookie）+ CLI token

## API 概览

| 端点 | 说明 |
|------|------|
| `GET /v1/meta` | 协议版本、能力位、包/版本计数 |
| `GET /v1/search?q=&category=&limit=&offset=` | 搜索，支持分类过滤与分页 |
| `GET /v1/categories` | 全部分类及包数 |
| `GET /v1/svgs?q=&set=`（别名 `/v1/icons`） | 可选包图标名列表（来自前端 `boxicons` 依赖） |
| `PATCH /v1/pkgs/:scope/:name` | 设置/清空包图标 `svg` 名（会话 cookie 或匹配 scope 的 XR_TOKEN） |
| `GET /v1/pkgs/:scope/:name` | 包元信息与版本列表 |
| `GET /v1/pkgs/:scope/:name/history` | 版本历史 |
| `GET /v1/pkgs/:scope/:name/:ver` | 版本详情（含 sha256 / source_hash / urls / deps） |
| `POST /v1/publish` | 发布（token 鉴权，支持 force / republish） |
| `DELETE /v1/pkgs/:scope/:name` | 删包（24h tombstone 冷却） |
| `GET /v1/auth/login` · `/v1/auth/callback` | OAuth 登录（Web UI） |
| `/v1/tokens/*` | token 创建 / 列表 / 撤销（按 scope 授权） |
| `PATCH /v1/tokens/:id` | 修改 token 备注 |

公开读接口带 `ETag` + `Cache-Control`（支持 304）；D1 计数实现 60s 滑动窗口限流（读 180/min、publish 20/min），超限返回 `429` + `Retry-After`。

## 本地开发

```bash
pnpm install
pnpm dev                    # http://localhost:8787
pnpm typecheck
```

初始化本地 D1：

```bash
pnpm wrangler d1 execute xen-registry --local --file=./schema.sql
```

`.dev.vars` 存放本地 secrets（**不进 git**）。字段见 `src/types.ts` 的 `Env`。

## 部署

需环境变量 `CLOUDFLARE_API_TOKEN` / `CLOUDFLARE_ACCOUNT_ID`：

```bash
pnpm wrangler d1 execute xen-registry --remote --file=./schema.sql
pnpm deploy
```

OAuth / JWT secrets 通过 wrangler secret 注入，不写入文件：

```bash
echo "<secret>" | pnpm wrangler secret put JWT_SECRET
echo "<id>"     | pnpm wrangler secret put GITHUB_CLIENT_ID
echo "<secret>" | pnpm wrangler secret put GITHUB_CLIENT_SECRET
echo "<id>"     | pnpm wrangler secret put GITEE_CLIENT_ID
echo "<secret>" | pnpm wrangler secret put GITEE_CLIENT_SECRET
```

OAuth 回调地址：`https://api.rtcnnavext.de5.net/v1/auth/callback?provider=github`（gitee 同理）。

## 实现要点

- **JWT 轮换**：claim 含 `iat`/`exp`，满 24h 才重签，7 天过期；无 sessions 表
- **跨子域会话**：cookie `SameSite=None; Secure; Domain=.rtcnnavext.de5.net`（api ↔ registry）
- **scope 归属**：登录时算出 `scopes`（本人 login + GitHub 组织列表）存进 JWT，Gitee 仅本人
- **force / republish**：force 只改非二进制字段，republish 整体覆盖
- **tombstone**：删包写墓碑，24h 冷却期 `409 tombstone_active`，过期惰性清理
- **URL 域名约束**：仅 github.com / githubusercontent.com / github.io / gitee.com / giteeusercontent.com / gitee.io 及子域

## 目录

```
src/index.ts      API 路由、发布/删除、缓存与限流
src/auth.ts       JWT / OAuth / 会话 / scope 归属
src/types.ts      Env 与数据行类型
schema.sql        D1 schema
migrate-2025-12.sql  增量迁移（source_hash / categories / readme / rate_limits）
wrangler.toml     Worker 配置与 D1 绑定
```

## 许可证

[MIT](./LICENSE) © x-lang contributors
