# SSRF Signal

一个面向 SSRF 测试的「接收 + 检索 + 研判」平台：HTTP 回连统一落在 8879，原始 TCP / gopher 回连落在可配置的 TCP 端口，后台管理复用 8879。

- **零第三方依赖**：Python 3.9+ 标准库 + SQLite
- **单进程双监听**：HTTP 8879 + 可选 TCP（默认 8880，可配置、可关闭），后台与查询 API 放在保留前缀 `/__ssrf`
- **响应契约可配置**：`response-marker` / `message` 可由环境变量或后台运行时覆盖，默认值为 `ssrf-response-marker`
- **可回查**：按 tag、User-Agent、时间范围、客户端 IP / CIDR、方法、传输协议、路径、状态与关键词检索
- **TCP / gopher 回连**：原始 TCP 负载写入同一套捕获、检索、研判、导出流程
- **可研判**：状态、备注、标签；后台操作有审计日志
- **Token 管理**：后台签发 / 吊销令牌，哈希存储、过期时间、权限范围、可选 tag 隔离
- **多管理员**：后台创建、禁用、重置密码、删除管理员；当前账号不能禁用/删除自己，至少保留一个启用管理员
- **捕获自动刷新**：捕获记录默认每 5 秒自动刷新，可在列表右上角关闭
- **日志查看**：应用运行日志用于排查服务问题；管理员操作审计用于追溯谁在何时、从哪些 IP 做了什么
- **GitHub 风格后台**：浅色、细边框、系统字体、顶部深色导航，简洁清晰
- **数据迁移**：自动导入旧版 `ssrf_connections.json`

## 界面预览

![登录页](docs/screenshots/01-login.png)

![概览](docs/screenshots/02-overview.png)

![捕获记录](docs/screenshots/03-requests.png)

![请求详情](docs/screenshots/05-request-drawer.png)

![访问令牌](docs/screenshots/06-tokens.png)

![管理员](docs/screenshots/13-admins.png)

![日志与审计](docs/screenshots/07-logs.png)

![操作审计](docs/screenshots/08-audit.png)

![TCP 回连](docs/screenshots/10-tcp-requests.png)

![TCP 详情](docs/screenshots/11-tcp-detail.png)

![运行配置](docs/screenshots/12-settings-custom.png)

## 快速启动

```bash
cd ssrf-server
SSRF_ADMIN_PASSWORD='选择一个足够长的管理员密码' \
  python3 ssrf_server.py
```

打开：

```text
http://127.0.0.1:8879/__ssrf/
```

默认监听 `0.0.0.0:8879`（HTTP）和 `0.0.0.0:8880`（TCP）；本地试跑建议显式指定 `SSRF_HOST=127.0.0.1`：

```bash
SSRF_HOST=127.0.0.1 \
SSRF_PORT=8879 \
SSRF_TCP_PORT=8880 \
SSRF_DATA_DIR=./data \
SSRF_ADMIN_USER=admin \
SSRF_ADMIN_PASSWORD='your-strong-admin-password' \
python3 ssrf_server.py
```

如果没有设置 `SSRF_ADMIN_PASSWORD` 且数据库里还没有管理员，程序会生成一个随机密码并只在启动时打印一次。首次管理员由 `SSRF_ADMIN_USER` 决定，默认 `admin`。

## 这个版本保留了什么

响应契约字段位于响应 JSON 最前面。本版本将原来的固定字段名 `tag` 改为 `response-marker`，避免和请求 tag 混淆：

```json
{
  "response-marker": "ssrf-response-marker",
  "message": "SSRF test received",
  "status": "success",
  "id": 42,
  "timestamp": "2026-12-15T03:23:07.750Z",
  "request_tag": "test-001",
  "client_info": {
    "ip": "10.0.0.1",
    "client_ip": "203.0.113.9",
    "port": 51234,
    "user_agent": "curl/8.5.0"
  },
  "request_info": {
    "method": "GET",
    "path": "/t/test-001/hello",
    "server_port": 8879
  }
}
```

- `response-marker` 是平台响应契约字段，默认 `ssrf-response-marker`，可在后台或环境变量中配置。
- `message` 默认 `SSRF test received`，同样可配置。
- 旧的 `client_info`、`request_info`、请求头扁平回显都保留。
- 额外增加 `id`、`timestamp`、`request_tag` 与真实客户端 IP。
- 响应头也会带 `X-SSRF-Response-Marker` 与 `X-SSRF-Message`。
- `HEAD` 按 HTTP 语义不返回 body，但响应头保留同样的契约。

> 注意：响应里的 `response-marker` 是平台响应契约字段；在后台/API 的记录里，`tag` 指的是从请求中提取的请求 tag，响应体里叫 `request_tag`。两个概念不要混用。

## 运行配置（后台可保存）

进入 **System → 运行配置**，可以修改并持久化以下配置：

| 配置 | 默认值 | 说明 |
| --- | --- | --- |
| 响应标记（response-marker） | `ssrf-response-marker` | 响应 JSON 最前面的固定字段 |
| 响应 message | `SSRF test received` | 响应 JSON 最前面的固定 message |
| 日志保留天数 | `730` | 捕获日志保留时间，`0` 表示永久保留 |
| 请求体保存上限 | `65536` 字节 | 超过上限会截断并标记 |
| 请求头保存上限 | `65536` 字节 | 超过上限会截断并标记 |
| CORS（仅捕获路径） | `*`、不启用预检 | Access-Control-Allow-Origin 模式、来源白名单、凭据、预检、允许方法/头等 |

- 保存后立即生效；响应 JSON 最前面的两个字段仍保持 `response-marker`、`message` 顺序
- 「恢复默认」会清除所有后台覆盖，回退到环境变量 / 内置默认值
- 配置保存在 SQLite `settings` 表，重启后仍然有效
- 修改和恢复默认都会写入审计日志
- `tag` / `message` 仅支持单行可打印 ASCII；tag 最长 128 字符，message 最长 256 字符
- 日志保留天数范围 0–3650；请求体/请求头上限范围 1–10MB（请求头最小 1024 字节）

环境变量作为默认值：

```bash
SSRF_RESPONSE_TAG='ssrf-response-marker'
SSRF_RESPONSE_MESSAGE='SSRF test received'
SSRF_RETENTION_DAYS=730
SSRF_MAX_BODY_BYTES=65536
SSRF_MAX_HEADERS_BYTES=65536
```

优先级：后台设置（DB） > 环境变量 / 内置默认值。后台设置可通过 System 页面清除。

> 开源使用建议：`ssrf-response-marker` 只是通用默认值，请按实际部署环境设置自己的响应标记，不要沿用样例或内部标识。

## CORS（仅捕获路径）

CORS 只作用于非 `/__ssrf/` 的 SSRF 回连捕获路径，不作用于后台、管理 API 或查询 API。配置保存在 SQLite `settings` 表的 `cors` 键中，修改立即生效并写入审计日志。

核心原理：

- 浏览器跨域请求前会先发 `OPTIONS` 预检；预检响应必须带 `Access-Control-Allow-Methods` 和 `Access-Control-Allow-Headers`
- 非简单请求（POST、PUT、PATCH、DELETE、JSON、自定义头）才会触发预检；简单 GET 不一定触发
- `Access-Control-Allow-Origin: *` 适用于不携带浏览器凭据的请求
- 携带 Cookie 的跨域请求必须使用精确 Origin + `Access-Control-Allow-Credentials: true`，不能使用 `*`
- 是否携带 Cookie 由前端 `fetch` 的 `credentials`/XHR 的 `withCredentials` 决定，服务端 CORS 只能放行或拒绝，不能强制前端带凭据
- 跨域携带的 Cookie 只匹配接收器域名（可能包含 `.sankuai.com` 等域 Cookie），不会带上原平台的 Cookie
- 预检 `OPTIONS` 不是真实的命中证据；默认不记录，只有 `cors.record_preflight=true` 时才写入

后台配置项：

- `enabled`：是否给捕获路径加 CORS
- `origin_mode`：
  - `wildcard`：固定 `*`，不能配 `allow_credentials`
  - `echo`：跟随请求 Origin 回显，支持测试/生产多来源
  - `allowlist`：只允许白名单中的精确 Origin 并回显
- `allow_origins`：`allowlist` 模式的精确 Origin 白名单
- `allow_credentials`：允许浏览器凭据；必须配合 `echo` 或 `allowlist`
- `preflight_enabled`：是否处理 OPTIONS 预检
- `allow_methods`、`allow_headers`：预检响应；`allow_headers=["*"]` 表示回显 `Access-Control-Request-Headers`
- `expose_headers`：实际响应允许 JS 读取的响应头
- `max_age`：预检缓存秒数
- `record_preflight`：是否把预检写入捕获日志，默认关闭
- `allow_private_network`：是否响应 Private Network Access 预检，默认关闭
- `echo_request_headers`：捕获响应 JSON 是否回显请求头；关闭后只保留 method/path/server_port，完整头仍写入日志数据库

风险提示：`echo` + `allow_credentials` 等价于允许任意来源携带凭据访问接收器；如果接收器可从公网访问，建议使用 `allowlist` + 精确 Origin，并限制 `echo_request_headers`（避免响应把 Cookie 回传给页面）。管理面始终不应开启 CORS。

## Tag 规则

请求 tag 按以下优先级提取：

1. Query 参数 `?tag=test-001`
2. 请求头 `X-SSRF-Tag: test-001` 或 `X-Tag: test-001`
3. 路径段 `/t/test-001/...`

允许字符：字母、数字、`_`、`.`、`:`、`-`，最长 64 字符。不携带 tag 的请求会被正常记录，只是无法按 tag 过滤。

TCP 回连会把首行当作请求 target 解析：`/t/test-001/...`、`/selector?tag=test-001` 同样可以提取 tag。

后台「Quick probe」可以直接生成带 tag 的 HTTP 地址。

## TCP / gopher 回连

新增一个原始 TCP 接收端口：

```bash
SSRF_TCP_PORT=8880     # 默认 8880；设为 0 关闭
```

行为：

- 接受原始 TCP 连接，记录对端 IP / 端口、目标端口、连接时间、原始字节
- 进入同一套 `requests` 存储；`transport=tcp`、`method=TCP`、`protocol=tcp`
- 首行视为 gopher selector / 请求 target，可用于提取 tag
- 文本按 UTF-8 保存，二进制按 Base64 保存，受 `SSRF_MAX_BODY_BYTES` 限制并标记截断
- 在后台可筛选 `传输协议 = TCP`、按 tag / 时间 / IP 检索、研判、导出
- 当前只捕获，不实现 gopher 的响应协议语义；后续可在同一个 handler 上扩展 gopher 应答

TCP 端口是独立的四层监听，不能复用 HTTP 反向代理路径；线上需要单独开放或做 TCP 四层转发。

## 客户端 IP

请求会同时记录：

- `remote_ip`：TCP 对端 IP（通常是网关或 NAT）
- `client_ip`：根据 `X-Forwarded-For` / `X-Real-IP` 解析出的有效客户端 IP
- `forwarded_for`：原始转发头

默认信任转发头（`SSRF_TRUST_FORWARDED=true`）。如果服务不只在可信网关之后，建议配置：

```bash
SSRF_TRUST_FORWARDED=true
SSRF_TRUSTED_PROXIES='10.0.0.0/8,172.16.0.0/12'
```

只有来自这些网段的 TCP 对端才会让转发头生效。检索时 `ip` 默认匹配 `client_ip`，可以用 `ip_scope=remote` 或 `ip_scope=any` 改变范围。

## 后台功能

入口：`/__ssrf/`

| 页面 | 功能 |
| --- | --- |
| 概览 | 请求量、唯一 IP / UA / tag、方法分布、状态分布、最近捕获、Top tag / UA / path、快速生成探测地址 |
| 捕获记录 | 组合筛选、分页、排序、默认 5 秒自动刷新、CSV / JSON 导出、请求详情、状态 / 备注 / tag 研判、删除 |
| 访问令牌 | 新建 / 吊销、权限范围、tag 隔离、过期时间、最近使用时间 |
| 管理员 | 查看管理员列表、最后登录来源/远程 IP，创建、禁用/启用、重置密码、删除 |
| 日志与审计 | 应用运行日志（文件 / 级别 / 关键词 / 自动刷新 / 上下文）+ 管理员操作审计（来源 IP / 远程 IP） |
| 系统 | 运行参数、响应契约、日志保留、采集上限、tag 规则、TCP 端口、API 示例、安全基线 |

请求详情里：

- Cookie / Authorization / X-API-Key 等敏感请求头默认遮罩，手动点「显示」才展开。
- body 若为 JSON 会自动格式化；二进制 body 以 Base64 保存并标注。
- 可以复制原始 HTTP 请求，方便复现。
- 状态支持：`new`（待研判）、`interesting`（值得关注）、`confirmed`（已确认）、`false_positive`（误报）、`ignored`（已忽略）。

### 应用日志与审计日志的区别

| 类型 | 用途 | 存储 | 典型内容 |
| --- | --- | --- | --- |
| 应用运行日志 | 排查服务本身的问题 | `data/logs/app.log` 及轮转文件 | 启动/停止、请求处理异常、housekeeping、登录事件、调试信息 |
| 管理员操作审计 | 追踪管理员行为，便于追责和取证 | SQLite `audit_logs` 表 | 登录/退出、Token 创建/吊销、请求研判/删除、管理员管理、运行配置修改 |

审计记录会同时保存**来源 IP**（经过可信代理解析后的客户端 IP）和**远程 IP**（TCP 对端），并附上操作者、动作、目标和详情。应用日志的上下文以纯文本 `key value` 形式展示 `username`、`client_ip`、`remote_ip` 等字段，不再使用标签块；完整字段仍可在折叠区查看。

## API

### 鉴权

后台页面使用 HttpOnly 会话 Cookie；脚本使用 API Token：

```http
Authorization: Bearer ssrf_...
```

同时兼容：

```http
X-API-Key: ssrf_...
Auth: ssrf_...
```

API Token 在后台创建，明文只显示一次，数据库只保存 SHA-256 哈希。

- scope `read`：检索、详情、统计、导出
- scope `triage`：额外允许修改记录的 `status` / `note`
- 可选 `tag_scope`：只能访问 tag 完全匹配该值的记录；导出和详情同样受限
- API Token 不能管理令牌、管理管理员、查看审计日志、修改运行配置或删除记录

### 接口

所有接口都在保留前缀下：

```text
GET    /__ssrf/health
POST   /__ssrf/api/auth/login
GET    /__ssrf/api/auth/me
POST   /__ssrf/api/auth/logout

GET    /__ssrf/api/v1/requests
GET    /__ssrf/api/v1/requests/{id}
PATCH  /__ssrf/api/v1/requests/{id}
DELETE /__ssrf/api/v1/requests/{id}
GET    /__ssrf/api/v1/stats
GET    /__ssrf/api/v1/requests/export?format=csv|json

GET    /__ssrf/api/admin/tokens
POST   /__ssrf/api/admin/tokens
POST   /__ssrf/api/admin/tokens/{id}/revoke
GET    /__ssrf/api/admin/admins
POST   /__ssrf/api/admin/admins
PATCH  /__ssrf/api/admin/admins/{id}
DELETE /__ssrf/api/admin/admins/{id}
GET    /__ssrf/api/admin/settings
PATCH  /__ssrf/api/admin/settings
POST   /__ssrf/api/admin/settings/reset
GET    /__ssrf/api/admin/logs
GET    /__ssrf/api/admin/audit
GET    /__ssrf/api/admin/system
```

`/api/admin/*` 只接受管理员会话；`/api/v1/*` 同时接受管理员会话和 API Token。

### 检索参数

`GET /__ssrf/api/v1/requests`

| 参数 | 说明 |
| --- | --- |
| `from` / `to` | ISO-8601 或 epoch 秒 / 毫秒，闭区间 |
| `tag` | 精确匹配请求 tag |
| `ua` | User-Agent 包含子串 |
| `ip` | 客户端 IP 精确匹配或 CIDR，如 `203.0.113.0/24` |
| `ip_scope` | `client`（默认）/ `remote` / `any` |
| `method` | HTTP 方法，大小写不敏感；TCP 记录为 `TCP` |
| `transport` | `http` / `tcp` |
| `path` | 路径包含子串 |
| `host` | Host 包含子串 |
| `q` | 在 path / query / body / headers / UA / tag / IP 中搜索 |
| `status` | `new` / `interesting` / `confirmed` / `false_positive` / `ignored` |
| `sort` | `newest`（默认）/ `oldest` |
| `limit` | 1–200，默认 50 |
| `offset` | 从 0 开始 |

多个条件默认以 AND 组合。示例：

```bash
curl -H "Authorization: Bearer ssrf_xxx" \
  "http://127.0.0.1:8879/__ssrf/api/v1/requests?tag=demo&ua=Chrome&ip=203.0.113.0/24&from=2026-12-15T00:00:00%2B08:00&limit=50"
```

返回：

```json
{
  "items": [],
  "total": 0,
  "limit": 50,
  "offset": 0,
  "has_more": false,
  "sort": "newest"
}
```

请求详情字段包含完整 headers、原始 query、body、`body_encoding`、`body_truncated`、研判信息等。

### 修改请求

`PATCH /__ssrf/api/v1/requests/{id}`，body：

```json
{
  "status": "confirmed",
  "note": "已验证可利用",
  "tag": "manual-tag"
}
```

- 管理员会话需要 `X-CSRF-Token`
- 带 `triage` scope 的 API Token 可以直接提交（不需要 CSRF）
- API Token 不能修改 `tag`
- 管理员会话可以修改 `tag`，留空或 `null` 清除

### 导出

```bash
curl -OJ -H "Authorization: Bearer ssrf_xxx" \
  "http://127.0.0.1:8879/__ssrf/api/v1/requests/export?format=csv&tag=demo"
```

CSV / JSON 都会应用当前过滤条件与令牌的 tag 范围。最多导出 50,000 条，超过时响应提供 `X-Export-Truncated: true`。

## 存储与迁移

数据目录默认 `./data`：

```text
data/
  ssrf.db              # SQLite（WAL）
  ssrf.db-wal
  ssrf.db-shm
  .secret              # 会话 CSRF 派生密钥，0600
  logs/
    app.log            # JSON Lines，按大小轮转
    app.log.1
  ssrf_connections.json  # 脱敏合成样例；只用于首次迁移
```

首次启动且数据库为空时，会自动查找并导入旧 `ssrf_connections.json`（支持项目根目录、`data/` 目录）。当前仓库内的是**脱敏合成样例**，不含真实抓包内容和 Cookie；旧文件保持原样，不删除；导入成功后会在 `meta` 表记录，避免重复导入。旧 `local.txt` 不导入。

已有数据库启动时会自动补齐新的 `transport` 列和 `settings` 表，不需要手工迁移。

保留策略：默认请求记录保留 730 天，按行过期清理（不再整库每 24 小时清空）；应用日志按 5MB × 5 个文件轮转。保留天数、响应契约和采集上限都可以在后台保存，也可通过环境变量提供默认值。

## 配置

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `SSRF_HOST` | `0.0.0.0` | 监听地址 |
| `SSRF_PORT` | `8879` | HTTP 监听端口 |
| `SSRF_TCP_PORT` | `8880` | 原始 TCP 监听端口；`0` 表示关闭 |
| `SSRF_ADMIN_PREFIX` | `/__ssrf` | 后台与 API 的保留前缀 |
| `SSRF_DATA_DIR` | `data` | 数据、数据库、日志目录 |
| `SSRF_ADMIN_USER` | `admin` | 管理员用户名 |
| `SSRF_ADMIN_PASSWORD` | 无 | 管理员密码；未设置且无管理员时生成一次性随机密码 |
| `SSRF_SECRET_KEY` | 无 | CSRF 派生密钥；未设置时使用 `data/.secret` |
| `SSRF_COOKIE_SECURE` | `auto` | `auto` / `always` / `never`；HTTPS 并识别 `X-Forwarded-Proto` |
| `SSRF_RETENTION_DAYS` | `730` | 请求日志保留天数，0 表示永久保留；后台可覆盖 |
| `SSRF_MAX_BODY_BYTES` | `65536` | 单请求 body 保存上限；后台可覆盖 |
| `SSRF_MAX_HEADERS_BYTES` | `65536` | 单请求 headers 保存上限；后台可覆盖 |
| `SSRF_TRUST_FORWARDED` | `true` | 是否信任转发头 |
| `SSRF_TRUSTED_PROXIES` | 空 | 可信代理 CIDR，逗号分隔；空表示信任任意对端 |
| `SSRF_SESSION_TTL_HOURS` | `12` | 后台会话有效期 |
| `SSRF_LOGIN_MAX_ATTEMPTS` | `5` | 登录失败窗口内最大次数 |
| `SSRF_LOGIN_WINDOW_SECONDS` | `300` | 登录失败统计窗口 |
| `SSRF_LOG_LEVEL` | `INFO` | `DEBUG` / `INFO` / `WARNING` / `ERROR` / `CRITICAL` |
| `SSRF_LOG_MAX_BYTES` | `5242880` | 单个日志文件上限 |
| `SSRF_LOG_BACKUPS` | `5` | 日志备份数量 |
| `SSRF_RESPONSE_TAG` | `ssrf-response-marker` | 响应标记（response-marker）的默认值；后台可覆盖 |
| `SSRF_RESPONSE_MESSAGE` | `SSRF test received` | 响应 message 的默认值；后台可覆盖 |

## 部署示例

使用 systemd（推荐，避免 `nohup` 后无人拉起）：

```ini
[Unit]
Description=SSRF Signal receiver
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/ssrf-signal
Environment=SSRF_HOST=0.0.0.0
Environment=SSRF_PORT=8879
Environment=SSRF_TCP_PORT=8880
Environment=SSRF_DATA_DIR=/opt/ssrf-signal/data
# 权限 600，内容为 SSRF_ADMIN_PASSWORD=...
EnvironmentFile=/etc/ssrf-signal.env
ExecStart=/usr/bin/python3 /opt/ssrf-signal/ssrf_server.py
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
```

反向代理注意：

- 直接把 8879 暴露给网关后，后台地址就是 `https://<host>/__ssrf/`。
- 8880 是独立 TCP 监听；需要四层端口映射或单独开放，不能靠 HTTP 反向代理的 path 规则转发。
- 不要把后台地址放在 `/__ssrf` 之外；探测器命中 `/__ssrf/` 前缀会被当作控制面，不进入捕获记录。
- 建议准备一个非硬编码的管理员密码，并收紧后台访问来源（IP 白名单、SSO 网关或内网访问）。
- HTTPS 终止后，`SSRF_COOKIE_SECURE=auto` 会根据 `X-Forwarded-Proto: https` 自动设置 Secure Cookie。

从旧版迁移：

1. 备份 `/opt/ssrf-signal/ssrf_connections.json`
2. 停掉旧的接收器进程
3. 把新代码放到同一目录并启动新入口 `ssrf_server.py`
4. 浏览器打开 `/__ssrf/`，用管理员密码登录
5. 在 Tokens 页面签发新 API Token，再更新调用方

## 安全说明

- 采集端口 8879 / TCP 端口设计上不需要鉴权，这是 SSRF 接收端的工作方式；请只在内网或受控四层入口暴露，不要放到公网。
- 后台会话 Cookie：HttpOnly、SameSite=Lax、可配置 Secure；写操作校验 CSRF。
- 管理密码使用 PBKDF2-HMAC-SHA256（600,000 次迭代）。API Token 只存 SHA-256 哈希，明文只在创建时返回一次。
- 登录按来源 IP 做失败限流。
- 页面使用严格 CSP；所有捕获字段在渲染前转义；敏感请求头默认遮罩。
- 请求 body 与 headers 有存储上限，超限会标记 `body_truncated` / `headers_truncated`。
- 如果服务不在可信代理之后，请关闭转发头信任或配置 `SSRF_TRUSTED_PROXIES`。

## 开源脱敏说明

- 默认响应标记为通用的 `ssrf-response-marker`，不包含任何内部标识；请通过后台或环境变量改成自己的值。
- `data/ssrf_connections.json` 是合成的迁移样例，使用文档保留地址段（`203.0.113.0/24`、`198.51.100.0/24`），不包含真实请求、Cookie 或 token。
- 截图使用本地合成演示数据生成。

## 本地开发与测试

```bash
python3 -m unittest discover -s tests -v
```

共 52 项，覆盖：CORS 预检与 Origin/Credentials 校验、响应契约与字段顺序、响应标记/message 与日志保留/采集上限运行时配置、tag 三种来源、客户端 IP / 可信代理、chunked / body 截断、TCP/gopher 原始回连、旧 JSON 迁移、认证与 CSRF、Token 生命周期 / 过期 / tag 范围、组合过滤、transport 过滤、IP CIDR、时间范围、分页、统计、导出、日志与审计、系统信息、多管理员生命周期、会话失效、来源/远程 IP 审计。

## 目录结构

```text
ssrf-server/
├── ssrf_server.py            # 入口
├── ssrf/
│   ├── app.py                # HTTP 路由、管理 API、静态资源
│   ├── auth.py               # 密码 / 会话 / Token 原语
│   ├── config.py             # 环境变量配置
│   ├── constants.py
│   ├── db.py                 # SQLite 数据层
│   ├── logging_setup.py      # JSON 日志与日志读取
│   ├── migration.py          # 旧 JSON 迁移
│   ├── tcp_listener.py       # 原始 TCP / gopher 回连监听
│   └── util.py
├── web/
│   ├── index.html
│   └── assets/
│       ├── app.js
│       ├── style.css
│       └── favicon.svg
├── docs/
│   ├── USAGE.md              # 系统使用说明（脱敏版）
│   └── screenshots/          # 使用合成数据生成的后台截图
├── skills/
│   ├── ssrf-signal/
│   │   ├── SKILL.md          # 配套 Skill（CLI 用法与测试流程）
│   │   ├── scripts/ssrfctl.py
│   │   ├── references/PRINCIPLES.md
│   │   ├── references/CLI.md
│   │   ├── references/DEMO.md
│   │   └── config.example.json
│   └── dist/ssrf-signal.skill# 打包后的 Skill
├── tests/
└── data/
    └── ssrf_connections.json # 脱敏的旧版迁移样例；首次启动自动迁移
```

## 配套 Skill

给 AI Agent 使用的 Skill 位于：

```text
skills/ssrf-signal/
```

它包含一个零依赖 CLI `scripts/ssrfctl.py`，用于：

- 生成 HTTP / TCP(gopher) 回调地址
- 向接收器发送自测探针，可选等待回连或稍后查询
- 按 tag / UA / IP / CIDR / 时间 / transport / 状态检索
- 查看请求详情、更新研判、统计和导出

安装到本机 Skill 目录：

```bash
cp -R skills/ssrf-signal ~/.agents/skills/ssrf-signal-0.2.0
cd ~/.agents/skills/ssrf-signal-0.2.0
cp config.example.json config.json   # 再填入 server/token
python3 scripts/ssrfctl.py config
```

配置文件加载优先级与 bas-hub-cli 风格一致：

```text
--config
> SSRF_SIGNAL_CONFIG
> config.${SSRF_SIGNAL_ENV}.json
> config.local.json
> config.json
> ~/.config/ssrf-signal/config.json
```

本地安装可同时准备 `config.json`（默认目标）和 `config.dev.json`（本地开发），用 `SSRF_SIGNAL_ENV=dev` 切换。Token 放在本地配置中，不要提交；skill 目录内的配置由独立 `.gitignore` 排除。

完整用法和实际演示见 [CLI 参考](skills/ssrf-signal/references/CLI.md) 与 [使用 Demo](skills/ssrf-signal/references/DEMO.md)；原理/边界见 [PRINCIPLES](skills/ssrf-signal/references/PRINCIPLES.md)。打包好的文件在 `skills/dist/ssrf-signal.skill`。Skill 不使用管理员密码，也不会主动创建 Token 或删除日志。

TAG 是可选的；tag 是相对固定的语义标签，不包含 uuid4；URL 默认包含一个独立的 uuid4 `<url-id>`，也可以自己指定。通常用 `list --tag` 搜索，同时提示查看最近 20 条。`wait` 也不是必须的，发送 payload 后可以过一段时间直接查询日志。

HTTP 域名经过网关、但 TCP 8880 不可通过该域名直达时，在配置中显式设置 `tcp_host`（可选 `tcp_port`），`probe-url --transport tcp` 和 `send-probe --transport tcp` 会使用它。

## 当前边界

- 单节点 SQLite，适合内网中低吞吐的 SSRF 接收与研判；高并发采集可以后续拆出独立接收层。
- 目前接收 HTTP(S) 回连和原始 TCP 回连，不包含 DNS / UDP 监听。
- TCP 监听当前只做原始载荷捕获，gopher 应答与更细的协议解析留待后续。
- 管理员目前是单一权限角色（所有管理员权限相同），但后台支持多个管理员账号；API Token 只有 `read` / `triage` 权限与可选 tag 范围。
- 还没有告警通知、Webhook、定时报告或跨主机聚合。
