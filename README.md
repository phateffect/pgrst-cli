# pgrst-cli

`pgrst` 是一个面向内部工程师和 Coding Agent 的轻量级 PostgREST CLI。它负责 OIDC Provider OIDC 登录、Resource 绑定的 Token、数据库到服务器的解析以及每服务器 SOCKS5 代理；PostgREST 查询语法保持原样。

它不是 PostgreSQL Client，不调用 `curl`、`psql` 或 PostgREST SDK，也不需要部署额外服务。

## 开发与构建

开发工具由 [mise](https://mise.jdx.dev/) 管理，Rust 版本见 `mise.toml`。

```bash
mise install
mise run check
mise run release
```

等价的 Cargo 命令：

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo build --release --locked
```

从源码安装：

```bash
cargo install --path . --locked
```

预编译包通过 GitHub Releases 提供。推送 `v*` tag 会触发 CI/CD 中的 Release 工作流，构建 macOS arm64、macOS x86_64、Linux x86_64 和 Linux arm64 压缩包及 SHA-256 校验文件。

## 配置

默认配置文件为 `~/.config/pgrst/config.toml`，支持 `XDG_CONFIG_HOME`。路径优先级：

```text
--config > PGRST_CONFIG > XDG_CONFIG_HOME/pgrst/config.toml > ~/.config/pgrst/config.toml
```

从示例开始：

```bash
mkdir -p ~/.config/pgrst
cp config.example.toml ~/.config/pgrst/config.toml
```

```toml
[auth]
issuer = "https://issuer.example.com"
client_id = "pgrst-cli"
resource_prefix = "urn:postgrest:resource"

[servers.a]
url = "https://pgrst-a.example.com"
proxy = "socks5h://127.0.0.1:1080"

[servers.b]
url = "https://pgrst-b.example.com"

[databases]
foo = "a"
bar = "b"
```

Database name 同时是逻辑名称、URL path prefix 和 JWT audience。`auth.resource_prefix` 是必填的 Resource URN 前缀，不包含结尾冒号；CLI 会追加 `:<database>`。例如前缀 `urn:postgrest:resource` 与数据库 `foo` 对应 `/foo`、audience `foo` 和 Resource `urn:postgrest:resource:foo`。内部系统的 URN 只写入本地配置，不需要出现在源码或公开文档中。

配置加载后会立即校验未知字段、Database/Server 引用、保留名称、URL 和代理。Server URL 只允许根路径的 HTTP/HTTPS；生产环境必须使用 HTTPS。未配置 proxy 的 Server 始终直连，不读取 `HTTP_PROXY`、`HTTPS_PROXY` 或 `ALL_PROXY`，也不会继承其他 Server 的代理。OIDC 请求默认直连。

## 使用

列出配置中的数据库，不发起网络请求：

```bash
pgrst databases
pgrst databases --json | jq .
```

交互登录并请求 OpenAPI 或 PostgREST 资源：

```bash
pgrst login foo
pgrst foo GET /
pgrst foo GET '/sellers?select=id,name&limit=10' | jq .
pgrst bar GET '/items?id=eq.123'
```

请求支持 `GET`、`HEAD`、`POST`、`PATCH`、`PUT`、`DELETE`、`OPTIONS`，Method 不区分大小写。

```bash
pgrst foo PATCH '/sellers?id=eq.123' \
  -H 'Prefer: return=representation' \
  -d '{"enabled":false}'

pgrst baz POST /rpc/refresh -d @payload.json
cat payload.json | pgrst baz POST /rpc/refresh -d @-
pgrst foo GET /sellers -i --timeout 10
```

有 Body 且未指定 Content-Type 时默认使用 `application/json`。`Authorization`、`Host` 等受管 Header 不能通过 `-H` 覆盖。响应 Body 原样写入 stdout；`-i` 额外输出状态和响应 Header。HTTP 4xx/5xx 的 Body 仍会保留。

## Token 与凭证

`pgrst` 使用 OIDC Discovery、Authorization Code + PKCE S256 和仅监听 `127.0.0.1` 的临时 callback。ID Token 与 Access Token 均验证签名、issuer、audience 和 expiration；Access Token 还验证目标 Resource 对应的 audience 与 role。

Access Token 的有效期由 issuer 决定，不写死为固定分钟数。进入默认 60 秒提前刷新窗口或已经过期时，CLI 自动使用 Refresh Token 刷新。Refresh Token Rotation 由 per-cache-key 跨进程锁、锁内重读和原子保存保护。Cache Key 包含 issuer、client_id 和 resource，不包含 Server URL 或 proxy，因此数据库迁移服务器后仍可复用原 Token。

**凭证只保存为本地明文文件，不使用 Keychain 或 Secret Service。** 文件位于 `~/.config/pgrst/tokens/`，锁位于 `~/.config/pgrst/locks/`。目录权限为 `0700`，文件权限为 `0600`，采用原子写入并拒绝符号链接和不安全路径。不要将凭证目录同步到项目或提交到版本控制。

```bash
pgrst auth status foo
pgrst login foo --force
pgrst logout foo
pgrst logout --all
```

`auth status` 只展示元数据，不导出完整 Token。`logout` 在 provider 支持时尝试撤销 Refresh Token；它不会注销浏览器中的 SSO Session。

## 非交互模式

```bash
pgrst --non-interactive foo GET /sellers
```

非交互模式允许使用缓存和自动刷新，但绝不打开浏览器或等待认证输入。无法认证时立即以退出码 `3` 失败。无 TTY 时默认采用该行为，可用 `--interactive` 显式覆盖。

## 退出码

| Code | 含义 |
| --- | --- |
| 0 | 成功 |
| 1 | 非预期内部错误 |
| 2 | 参数或配置错误 |
| 3 | 本地认证失败或需要认证 |
| 4 | 网络、代理或 TLS 错误 |
| 5 | HTTP 非 2xx 响应，包括服务端 401/403 |

## 测试与可选 E2E

`cargo test` 使用临时目录及本地 Mock OIDC、HTTP 和 SOCKS5 服务，不依赖真实 OIDC Provider、生产数据库或生产代理。

需要验证真实测试环境时，部署隔离的 OIDC Provider、Caddy、PostgREST `foo`/`bar`、PostgreSQL 和 SOCKS5 Proxy，使用专门的测试配置运行本页验收命令。必须额外确认：foo Token 无法访问 bar；缺失或错误 `aud` 的 JWT 被拒绝；写请求使用测试数据并得到调用者授权。真实 E2E 不是默认测试或本地 MVP 的完成条件。

## CI 与发布

GitHub Actions 在 push 和 pull request 上执行格式、Clippy、测试及 release 构建检查。维护者确认版本提交后打 tag：

```bash
git tag v0.1.0
git push origin v0.1.0
```

tag 工作流先运行质量门禁，再在四个原生 runner 上构建并上传 Release 资产。
