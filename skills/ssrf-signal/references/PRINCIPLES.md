# SSRF Signal 原理与边界

这份文档解释“为什么这样用”，需要判断 tag 归属、响应标记、TCP/gopher 或配置优先级时再读。日常操作先看 [SKILL.md](../SKILL.md)；命令参数看 [CLI.md](CLI.md)。

## 1. 数据流

```text
被测目标 ──回调──> HTTP 8879 / TCP 8880
                      │
                      ├─ 解析 tag、客户端 IP、headers、body
                      ├─ 写入 SQLite
                      └─ 查询 API / 后台页面
```

SSRF Signal 是**回连接收器**：它不主动扫描或请求目标，只接收目标在授权测试中发出的回调。发送 payload 的含义是：

- `probe-url` 只生成回调 URL，**不发送、不产生记录**；tag 只是可选标记，不能代替 URL；
- 自测时：请求生成的 URL，或调用 `send-probe` 直接向接收器发一个探针；
- 目标测试时：由授权测试工具/目标请求携带这个 URL；
- 平台不会替你去打目标，也不会绕过目标侧的权限校验。

`wait` 只轮询已经捕获的记录，不发送 payload。生成 URL 后直接 `wait` 一定没有结果；必须先真正发送 URL。

同一个 SSRF Signal 实例提供：

- HTTP 接收和后台/查询 API（默认 `8879`）
- 原始 TCP / gopher 载荷接收（默认 `8880`）
- 后台和 API 前缀默认 `/__ssrf`

## 2. 回调地址与 TCP Host

配置中的 `server` 是 HTTP 入口所在的站根地址，例如 `https://ssrf.example.com`。它通常经过网关或反向代理。

除非显式配置，`probe-url --transport tcp` 会复用 `server` 的主机名作为 TCP host。这在不经过网关、目标可以直接解析该主机时没问题；但当域名经过网关时，`server` 的主机很可能只映射 HTTP，目标无法通过该域名访问 TCP 8880。因此配置支持单独的：

```json
{
  "server": "https://ssrf.example.com",
  "tcp_host": "203.0.113.10",
  "tcp_port": 8880
}
```

优先级：

- `probe-url/send-probe --transport tcp` 会优先使用 `tcp_host`
- 否则使用 `server` 的 hostname
- 端口使用 `--tcp-port` 或配置 `tcp_port`（默认 `8880`）

如果 TCP 入口是另一台四层转发设备，把它配置为 `tcp_host` 即可。`send-probe --transport tcp` 只能验证当前运行 CLI 的机器到该 host 的网络连通性；目标机是否可达需要目标侧单独验证。

## 3. 请求 Tag

请求 tag 是可选的，用于把一次测试和一串回连关联起来。不携带 tag 的请求同样会被记录，可以用发送时间、来源 IP、User-Agent、路径等其他条件查询。

tag 使用相对固定的语义标签（如 `ssrf-target` / `ssrf-selftest` / `ssrf-tcp`），**不包含 uuid4**。URL 默认带一个独立的 `<url-id>` 随机段（uuid4），也可以自己指定；URL 的唯一性来自 `<url-id>`，不是 tag。搜索时直接用 `list --tag <完整 tag>` 即可：

```bash
TAG="ssrf-target"
URL_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
# URL: <server>/t/<tag>/<url-id>/<path>
```

捕获端的 tag 提取优先级：

1. Query 参数：`?tag=...`
2. 请求头：`X-SSRF-Tag` / `X-Tag`
3. 路径段：`/t/<tag>/...`

TCP / gopher 的 tag 从首行路径或查询中提取。记录中的 `tag` 字段是**请求 tag**；响应里的 `response-marker` 是平台响应契约字段，两者不是一回事。

## 4. 响应契约

捕获请求成功时的响应最前面两个字段是：

```json
{
  "response-marker": "ssrf-response-marker",
  "message": "SSRF test received"
}
```

- `response-marker` 默认 `ssrf-response-marker`，可由管理员在后台或环境变量配置。
- 响应头对应 `X-SSRF-Response-Marker` / `X-SSRF-Message`。
- 请求记录中还有一个独立的 `request_tag`，表示从请求中提取的 tag。
- 响应头、字段顺序和 `HEAD` 语义是兼容契约，普通测试不要依赖除 `response-marker`、`message` 以外的额外字段。

## 5. 查询和分页

列表 API / `list` / `search` 的过滤条件是 AND 关系：

- `tag` 精确匹配，`ua` / `path` / `host` / `q` 包含匹配
- `ip` 支持单 IP 和 CIDR；`ip_scope` 控制匹配客户端 IP、TCP 远程 IP 或任意者
- `from` / `to` 支持 ISO-8601 或 epoch
- `method`、`transport`、`status` 用于缩小结果
- `sort` 支持 `newest` / `oldest`，`limit` 默认 20、最大 200，`offset` 分页

`wait` 本质上是带 `sort=newest` 的列表轮询，出现匹配记录就返回；它不会发送 payload。`wait` 不是必须的：发送后可以先做其他事情，过一段时间再查；也可以用 `list --from <发送时间>` 过滤。为了不匹配历史记录，建议发送前生成带随机后缀的 tag：

```bash
TAG="ssrf-target"
START=$(date +%s)
# 发送 payload 后，稍后查询：
python3 "$CLI" list --tag "$TAG" --json
# 同时查看最近 20 条，避免漏掉无 tag 回连：
python3 "$CLI" list --sort newest --limit 20
# 无 tag 时才用时间过滤：
python3 "$CLI" list --from "$START" --limit 20
```

## 6. 鉴权模型

- 后台页面使用管理员会话 + CSRF；CLI/自动化不使用管理员密码，使用 API Token。
- Token 权限：
  - `read`：列表、详情、统计、导出
  - `triage`：额外允许 PATCH `status` / `note`
- Token 可以绑定 `tag_scope`，此时只能查询/更新该 tag 的记录；此限制在查询层生效，CLI 无法绕过。
- `get` 默认会遮罩 Cookie、Authorization、X-API-Key 等敏感请求头；需要原始详情时 `--json` 或 `--show-secrets`。
- CLI 没有删除记录、管理管理员、创建/吊销 Token 的命令。保持最小权限。
- API Token 失效、过期或范围不符时返回 401/403；此时不要尝试管理员密码。

## 7. 配置加载

从高到低：

```text
--config PATH
SSRF_SIGNAL_CONFIG
config.${SSRF_SIGNAL_ENV}.json
config.local.json
config.json
$HOME/.config/ssrf-signal/config.json
```

`SSRF_SIGNAL_ENV` 兼容 `SKILL_ENV`。环境变量 `SSRF_SIGNAL_SERVER`、`SSRF_SIGNAL_TOKEN`、`SSRF_SIGNAL_ADMIN_PREFIX`、`SSRF_SIGNAL_TCP_HOST`、`SSRF_SIGNAL_TCP_PORT`、`SSRF_SIGNAL_TIMEOUT`、`SSRF_SIGNAL_INSECURE` 会覆盖配置文件中的对应值。

配置字段：

- `server`：站点根地址，不含 `/__ssrf`
- `admin_prefix`：默认 `/__ssrf`
- `token`：API Token
- `tcp_host`：可选，TCP/gopher 可达的 IP 或主机名；不填则使用 `server` 的 hostname
- `tcp_port`：默认 `8880`
- `timeout`：HTTP 请求超时
- `insecure`：内网自签证书时可设 `true`

Token 和本地 profile 不要提交到仓库；skill 目录内的 `.gitignore` 已排除本地配置。

## 8. 底层 API

```text
GET    /__ssrf/health
GET    /__ssrf/api/v1/requests
GET    /__ssrf/api/v1/requests/{id}
PATCH  /__ssrf/api/v1/requests/{id}
GET    /__ssrf/api/v1/stats
GET    /__ssrf/api/v1/requests/export?format=csv|json
```

请求头：`Authorization: Bearer ssrf_...`；同时兼容 `X-API-Key` 和 `Auth`。CLI 使用这些接口，`--json` 返回原始结构。

## 9. TCP / gopher 边界

- TCP 接收器只记录原始字节；不实现 gopher 菜单、文件读取协议或完整应答。
- 只建立连接再关闭、没有发送任何字节（例如 `health` 的 TCP 连通性检查）不产生记录。
- `health` 默认检查 HTTP health 和 TCP connect；`--skip-tcp` 只检查 HTTP。TCP connect 从当前机器发起，失败可能只是当前网络/目标侧不可达。
- gopher 型回调地址示例：`gopher://tcp_host:8880/_/t/<tag>/probe`。
- 目标发出的第一行（或首个非空行）用于提取 path/query/tag；二进制 body 按 Base64 保存。
- 8880 需要在目标侧可达；如果 `server` 域名过网关，按第 2 节配置 `tcp_host`，并确认四层端口映射。
- `send-probe --transport tcp` 仅验证 CLI 当前机器到 TCP 入口可达，不验证目标侧网络。

## 10. 存储与保留

- 捕获记录、Token、管理员和审计日志都在 SQLite 中；后台「运行配置」可调整日志保留天数（默认 730 天）。
- 应用运行日志按文件轮转，和管理员操作审计不是同一份数据。
- 保留时间、body/header 保存上限由管理员在后台配置；不是 CLI 的职责。

## 11. 不要做的事

- 不扫描或测试未授权目标。
- 不把 `send-probe` 当成对目标发起攻击的能力；它只验证接收器。
- 不创建/吊销 Token、不删除记录、不改管理员或运行配置。
- 不输出完整 Token、Cookie、Authorization 或大段未经授权目标的回连数据。
- 不依赖网关域名的 TCP 解析；需要时显式配置 `tcp_host`。
