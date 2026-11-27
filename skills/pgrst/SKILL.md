---
name: pgrst
description: 使用 pgrst 访问已配置的 PostgREST 数据库，检查认证、读取 OpenAPI、查询过滤、调用 RPC 和处理非交互认证失败。默认只读，写操作必须遵守调用者授权和确认策略。
---

# pgrst

使用 `pgrst` 访问配置中的 PostgREST 数据库。优先添加 `--non-interactive`，不要尝试导出 Token、读取凭证文件或修改认证实现。

## 发现与认证

```bash
pgrst databases --json
pgrst auth status foo
```

`databases` 不发起网络请求。认证状态只包含元数据。非交互认证失败时停止并报告需要人工执行 `pgrst login <database>`；不要等待浏览器或反复重试。

## 读取

获取数据库 OpenAPI Schema：

```bash
pgrst --non-interactive foo GET / | jq .
```

查询资源：

```bash
pgrst --non-interactive foo GET \
  '/sellers?select=id,name&enabled=is.true&order=id.desc&limit=10&offset=0' | jq .
```

PostgREST 常用语法：

- `select=id,name,items(*)`：选择列或嵌入资源。
- `id=eq.123`、`name=ilike.*alice*`：过滤；保留完整 query string 并用单引号保护。
- `order=id.desc,name.asc`：排序。
- `limit=10&offset=20`：分页。
- `or=(enabled.is.true,role.eq.admin)`：组合条件，遵循 PostgREST 自身语法。

用 `jq` 处理响应，不要求 CLI 格式化 JSON：

```bash
pgrst --non-interactive foo GET '/sellers?select=id,name' | jq '.[].id'
```

HTTP 非 2xx 时退出码为 5，PostgREST 错误 Body 仍在 stdout。诊断信息在 stderr。需要状态与响应 Header 时添加 `-i`，此时不要直接交给 `jq`。

## 写入与 RPC

写操作必须符合用户授权和相应确认策略，不得把示例中的写请求当作默认行为。使用明确过滤条件，避免无过滤条件的 PATCH/DELETE。

```bash
pgrst --non-interactive foo PATCH '/sellers?id=eq.123' \
  -H 'Prefer: return=representation' \
  -d '{"enabled":false}'

pgrst --non-interactive foo POST /rpc/refresh \
  -d '{"seller_id":123}'

pgrst --non-interactive foo POST /sellers -d @payload.json
cat payload.json | pgrst --non-interactive foo POST /sellers -d @-
```

Body 默认 Content-Type 为 `application/json`。不要覆盖 `Authorization`、`Host` 或其他受管 Header，不要自行指定 JWT Role。认证失败不代表匿名访问，代理失败也不要改为绕过代理。
