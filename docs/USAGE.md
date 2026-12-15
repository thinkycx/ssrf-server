# SSRF Signal 使用说明

本文档面向部署者和日常使用人员，介绍登录、回连捕获、检索、研判、Token、运行配置、日志和 API 的完整使用流程。

> 文档、示例和截图中的人名、域名、IP、token、tag 均为合成或占位数据，不包含真实环境信息。示例使用的文档地址段为 `203.0.113.0/24` 和 `198.51.100.0/24`。

## 1. 访问后台

后台和管理 API 都复用 HTTP 端口，默认前缀为 `/__ssrf`：

```text
http://<ssrf-host>:8879/__ssrf/
```

如果服务前面有 HTTPS 网关，使用类似：

```text
https://<ssrf-host>/__ssrf/
```

默认管理员用户是 `admin`，密码由部署时设置的 `SSRF_ADMIN_PASSWORD` 决定。如果启动时没有设置密码且数据库里没有管理员，程序会生成一次性随机密码并打印在启动输出中。

登录页：

![登录页](screenshots/01-login.png)

## 2. 先了解两个端口

| 端口 | 默认 | 用途 |
| --- | --- | --- |
| HTTP 接收 | `8879` | 接收 HTTP/HTTPS 回连；后台和管理 API 也在该端口 |
| TCP 接收 | `8880` | 接收原始 TCP / gopher 回调；可通过 `SSRF_TCP_PORT` 配置，`0` 关闭 |

两个端口都不需要业务鉴权，这是回连接收端的预期行为。线上应通过内网、安全组或四层端口映射限制来源。

## 3. 开始一次测试

### 3.1 HTTP 回连

在后台「概览 → 快速探测」输入 tag 和路径，会生成一个回调地址。也可以用命令行自行构造：

```bash
# 方式一：Query 参数
curl "http://<ssrf-host>:8879/probe?tag=demo-001"

# 方式二：路径前缀
curl "http://<ssrf-host>:8879/t/demo-001/probe"

# 方式三：请求头
curl -H "X-SSRF-Tag: demo-001" "http://<ssrf-host>:8879/headless-probe"
```

成功时返回 JSON，最前面两个字段是响应契约：

```json
{
  "response-marker": "ssrf-response-marker",
  "message": "SSRF test received",
  "status": "success",
  "id": 42,
  "timestamp": "2026-12-15T06:00:00.000Z",
  "request_tag": "demo-001",
  "client_info": {
    "ip": "198.51.100.10",
    "client_ip": "203.0.113.9",
    "port": 51234,
    "user_agent": "curl/8.5.0"
  },
  "request_info": {
    "method": "GET",
    "path": "/t/demo-001/probe",
    "server_port": 8879
  }
}
```

请求 tag 的优先级：

1. Query 参数 `?tag=...`
2. 请求头 `X-SSRF-Tag` 或 `X-Tag`
3. 路径 `/t/<tag>/...`

请求记录在后台/API 里的 `tag` 字段是**请求 tag**；响应里的 `response-marker` 是**平台响应契约字段**，默认值可以配置。两者不是同一个字段。

响应契约的默认值是 `ssrf-response-marker` / `SSRF test received`，可以在「系统设置 → 运行配置」修改；修改后响应 JSON 的前两个字段仍然是 `response-marker`、`message`。

### 3.2 TCP / gopher 回连

用 `nc`、gopher 客户端或其他工具连接到 TCP 端口，发送原始数据：

```bash
printf '/t/gopher-demo/selector\r\n' | nc 127.0.0.1 8880
```

系统会记录：

- 连接时间、`remote_ip`、`client_ip`
- 源端口、目标端口
- 原始 payload（文本或 Base64）
- 首行解析出的 path / query / tag
- `transport=tcp`、`method=TCP`、`protocol=tcp`

gopher 的首行同样支持 `/t/<tag>/...` 和 `?tag=...`。当前 TCP 监听只负责捕获原始字节，不实现 gopher 应答协议；后续可以在同一监听上扩展。

## 4. 检索和查看日志

进入「捕获记录」，核心筛选条件：

捕获列表默认开启 **5 秒自动刷新**，可在列表右上角关闭；关闭后仍可手动刷新。自动刷新会保留当前筛选条件和页码。

| 条件 | 示例 | 说明 |
| --- | --- | --- |
| tag | `demo-001` | 精确匹配请求 tag |
| User-Agent | `Chrome` | 包含匹配 |
| IP / CIDR | `203.0.113.0/24` | 可按客户端、远端或任意 IP 范围 |
| 时间范围 | 最近 1 小时 / 24 小时 / 7 天 / 全部 | 也可以自定义起止时间 |
| 方法 | `GET` / `POST` / `TCP` | HTTP 与 TCP 记录通用 |
| 传输协议 | `HTTP` / `TCP` | 过滤回连类型 |
| 研判状态 | 待研判 / 值得关注 / 已确认 / 误报 / 已忽略 | 按研判状态查看 |
| 路径 | `/api/` | 路径包含匹配 |
| 全文字段 | `needle` | 在 path、query、body、header、UA、tag、IP 中查找 |

点击任意记录打开详情抽屉：

- 查看请求方法、路径、客户端 IP、远端 IP、Host、User-Agent、端口
- 查看请求头、Query 参数、请求体
- 查看原始请求或原始 TCP 数据
- 修改研判状态、tag 和备注
- 删除记录（管理员会话）
- Cookie / Authorization / X-API-Key 等敏感请求头默认遮罩

![捕获记录](screenshots/03-requests.png)

## 5. 研判状态

| 状态 | 含义 |
| --- | --- |
| `new`（待研判） | 新捕获，尚未处理 |
| `interesting`（值得关注） | 有迹象，需要进一步分析 |
| `confirmed`（已确认） | 已确认存在相关问题 |
| `false_positive`（误报） | 已确认是正常流量 |
| `ignored`（已忽略） | 低价值或无需继续处理 |

在详情抽屉里保存状态和备注后，记录会立即更新；后台操作会记录到审计日志。

## 6. Token 管理

进入「访问令牌」：

- 新建 Token 时明文只会显示一次，请立即保存
- 权限范围：
  - `read`：检索、详情、统计、导出
  - `triage`：额外允许更新 `status` 和 `note`
- 可选请求 Tag 范围：只允许访问 tag 完全匹配的记录，详情、统计和导出都受限
- 支持有效期（7 / 30 / 90 天或永不过期）和吊销
- 列表只显示前缀、权限、过期时间、最近使用时间

调用 API 时使用：

```http
Authorization: Bearer ssrf_<token>
```

或者：

```http
X-API-Key: ssrf_<token>
```

不要把 Token 放在 URL、日志或公开仓库中。后台管理员密码和 API Token 是两种不同凭据，不要混用。

## 7. 管理员管理

进入「管理员」页面可以管理多个后台管理员账号：

- 查看管理员列表、状态、最近登录时间、登录来源 IP 和远程 IP
- 新建管理员：用户名 1–64 位，密码至少 12 个字符
- 禁用 / 启用管理员：禁用后无法登录，现有会话立即失效
- 重置密码：重置后该管理员现有会话立即失效；重置自己的密码会退出当前登录
- 删除管理员：删除后不可恢复，现有会话立即失效

安全约束：

- 当前登录账号不能禁用或删除自己
- 系统始终保留至少一个启用的管理员
- 所有管理员拥有相同的后台权限
- 管理员管理只接受后台会话 + CSRF，不接受 API Token
- 这些操作都会写入审计日志

管理员登录后最近一次成功登录的来源 IP / 远程 IP 会显示在管理员列表里。

![管理员](screenshots/13-admins.png)

管理员管理 API（只接受后台会话 + CSRF）：

```text
GET    /__ssrf/api/admin/admins
POST   /__ssrf/api/admin/admins
PATCH  /__ssrf/api/admin/admins/{id}
DELETE /__ssrf/api/admin/admins/{id}
```

## 8. 运行配置

进入「系统设置 → 运行配置」，以下配置会保存到 SQLite，重启后仍然有效：

| 配置 | 默认值 | 说明 |
| --- | --- | --- |
| 响应标记（response-marker） | `ssrf-response-marker` | 响应 JSON 的固定字段；请按部署环境改为自己的值 |
| 响应 message | `SSRF test received` | 响应 JSON 的固定 message |
| 日志保留天数 | `730` | 捕获日志保留时间；`0` 表示永久保留 |
| 请求体保存上限 | `65536` 字节 | 超过上限会截断并标记 |
| 请求头保存上限 | `65536` 字节 | 超过上限会截断并标记 |

- 修改立即生效
- 「恢复默认」清除所有后台覆盖，回退到环境变量或内置默认值
- 修改和恢复默认都会写入审计日志
- 响应标记 / message 只支持单行可打印 ASCII，响应标记最长 128、message 最长 256 字符
- 日志保留天数范围 0–3650
- 请求体/请求头上限范围 1–10MB（请求头上限最小 1024 字节）

后台运行配置只影响应用行为；端口、可信代理、Cookie 策略等仍由环境变量控制，修改后需要重启。

## 9. 日志和审计

「日志与审计」包含两个页签，页面上方会直接说明二者用途：

| 类型 | 用途 | 存储 | 典型内容 |
| --- | --- | --- | --- |
| 应用运行日志 | 排查服务自身问题 | `data/logs/app.log` + 轮转文件 | 启动/停止、异常、housekeeping、登录事件、调试信息 |
| 管理员操作审计 | 追踪管理员行为、追责与取证 | SQLite `audit_logs` | 登录/退出、Token 创建/吊销、研判/删除、管理员管理、运行配置修改 |

- 应用日志可按文件、最低级别和关键字筛选，支持自动刷新；每条日志的上下文以纯文本 `key value` 形式展示 `username`、`client_ip`、`remote_ip` 等字段，完整字段仍在折叠区
- 审计日志展示操作者、动作、目标、**来源 IP**、**远程 IP**、时间和详情
- 来源 IP 是经过可信代理解析后的客户端 IP；远程 IP 是 TCP 对端地址
- 应用日志按大小轮转（默认 5MB × 5 个文件）；捕获请求日志和审计日志保存在 SQLite，捕获日志默认保留 730 天
- 这三者不是同一份数据

![日志与审计](screenshots/07-logs.png)

![管理员操作审计](screenshots/08-audit.png)

## 10. API 速查

设：

```bash
export SSRF_BASE_URL='https://ssrf.example.com'
export SSRF_ADMIN_PREFIX='/__ssrf'
export SSRF_TOKEN='ssrf_<token>'
API="${SSRF_BASE_URL}${SSRF_ADMIN_PREFIX}/api/v1"
```

### 查询记录

```bash
# 按 tag 查询
curl -s -H "Authorization: Bearer ${SSRF_TOKEN}" \
  "${API}/requests?tag=demo-001&limit=50"

# 按 UA、时间、IP/CIDR 组合查询
curl -s -H "Authorization: Bearer ${SSRF_TOKEN}" \
  "${API}/requests?ua=Chrome&from=2026-12-01T00:00:00%2B08:00&ip=203.0.113.0/24"

# TCP/gopher 记录
curl -s -H "Authorization: Bearer ${SSRF_TOKEN}" \
  "${API}/requests?transport=tcp"

# 详情
curl -s -H "Authorization: Bearer ${SSRF_TOKEN}" \
  "${API}/requests/42"

# 统计
curl -s -H "Authorization: Bearer ${SSRF_TOKEN}" "${API}/stats"
```

### 研判

有 `triage` 范围时：

```bash
curl -s -X PATCH -H "Authorization: Bearer ${SSRF_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"status":"confirmed","note":"已复现"}' \
  "${API}/requests/42"
```

带 tag 范围的 Token 无法修改 `tag`，也无法访问范围外记录。管理员会话可以修改 `tag`。

### 导出

```bash
curl -s -H "Authorization: Bearer ${SSRF_TOKEN}" \
  "${API}/requests/export?format=csv&tag=demo-001"
```

### 检索参数

`tag`、`ua`、`ip`、`ip_scope`、`from`、`to`、`method`、`path`、`host`、`q`、`status`、`transport`、`sort`、`limit`、`offset`。

常用说明：

- `from` / `to`：ISO-8601 或 epoch 秒 / 毫秒
- `ip_scope`：`client`（默认）/ `remote` / `any`
- `limit` 最大 200
- `transport`：`http` / `tcp`

完整接口和错误返回见 [README](../README.md) 或后台「系统设置 → API 访问」。

## 11. 数据保留与迁移

- 捕获日志默认保留 730 天，按行过期清理
- 旧版 `ssrf_connections.json` 在数据库为空时自动导入；仓库内是脱敏合成样例
- 建议定期备份 `data/ssrf.db`（以及 `data/.secret`）
- 应用日志在 `data/logs/app.log` 及其轮转文件中

## 12. 安全建议

- 使用强管理员密码，并只在内网或受控入口暴露后台
- API 自动化使用 Token，不在脚本中保存管理员密码
- Token 按任务最小权限签发；需要隔离时绑定 tag 范围
- 线上不要使用默认响应标记，按实际部署设置
- HTTP/TCP 接收端口不需要业务鉴权，但必须限制来源
- 不要把真实抓包、Cookie、Authorization 或 Token 提交到公开仓库

## 13. 故障排查

| 现象 | 排查 |
| --- | --- |
| 浏览器打开不是后台 | 确认地址是 `<host>/__ssrf/`，而不是根路径 |
| 登录失败 | 确认管理员密码环境变量；连续失败后会按 IP 限流 |
| 探测请求没有入库 | 确认访问的是接收端口 8879 / TCP 8880，而不是后台路径；检查保留期和数据库空间 |
| TCP 无记录 | 确认 `SSRF_TCP_PORT` 不是 0，且端口已开放；确认发送后连接被关闭或等待超时 |
| API 返回 401 | Token 无效、已吊销或已过期；重新在后台签发 |
| API 返回 403 | 缺少 scope，或 Token 的 tag 范围不允许 |
| 数据被清理 | 查看「系统设置 → 运行配置」的日志保留天数；0 表示永久保留 |
| 响应标记不是预期值 | 检查后台运行配置和环境变量；后台覆盖值优先 |

## 14. 配套 Skill

仓库内提供了面向 AI Agent 的简化 Skill：

```text
skills/ssrf-signal/SKILL.md
```

它教 AI 如何连接本环境、查询和导出日志、更新研判状态，以及何时需要向用户索要 Token。
