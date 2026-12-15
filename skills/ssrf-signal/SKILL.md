---
name: ssrf-signal
description: 查询和研判 SSRF Signal 接收器中的回连日志。用于用户要求查看 SSRF 探测结果、按 tag / UA / IP / 时间 / transport 检索回连、查看请求详情、更新研判状态、统计或导出时。
---

# SSRF Signal

SSRF Signal 是一个 SSRF 回连日志接收、检索与研判平台。HTTP 采集端口默认 `8879`，原始 TCP / gopher 采集端口默认 `8880`，后台与查询 API 位于保留前缀 `/__ssrf`。

这个 skill 只做一件事：教 Agent 如何通过 API 查询和研判日志。它不负责部署、恢复管理员密码或修改系统配置。

## 连接配置

从环境变量读取，不要硬编码到命令里：

```bash
export SSRF_BASE_URL="${SSRF_BASE_URL:-http://127.0.0.1:8879}"
export SSRF_ADMIN_PREFIX="${SSRF_ADMIN_PREFIX:-/__ssrf}"
export SSRF_TOKEN="${SSRF_TOKEN:-}"
API="${SSRF_BASE_URL%/}${SSRF_ADMIN_PREFIX}/api/v1"
HEALTH="${SSRF_BASE_URL%/}${SSRF_ADMIN_PREFIX}/health"
```

鉴权只使用 API Token：

```http
Authorization: Bearer ssrf_<token>
```

不要使用管理员密码登录 API，也不要把 Token 放进 URL、提交记录或最终回答。

如果 `SSRF_TOKEN` 为空，向用户说明：请在后台「访问令牌」页面创建一个 Token，并设置 `SSRF_TOKEN`。只需要查询时使用 `read` 范围；需要更新状态/备注时使用 `read + triage`；如果用户已经给了 tag 范围，保持原样，不要尝试绕过。

先检查服务是否可达：

```bash
curl -sS "${HEALTH}"
```

## 核心接口

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| GET | `/requests` | 检索回连日志 |
| GET | `/requests/{id}` | 查看单条详情 |
| PATCH | `/requests/{id}` | 更新 `status` / `note` |
| GET | `/stats` | 统计 |
| GET | `/requests/export` | CSV / JSON 导出 |

这里的 `${API}` 已经包含 `/__ssrf/api/v1`。

## 检索日志

```bash
curl -sS -H "Authorization: Bearer ${SSRF_TOKEN}" \
  "${API}/requests?tag=demo-001&limit=50"
```

可用过滤条件（AND 组合）：

- `tag`：精确匹配请求 tag
- `ua`：User-Agent 包含字符串
- `ip`：IP 精确匹配或 CIDR，如 `203.0.113.0/24`
- `ip_scope`：`client`（默认）/ `remote` / `any`
- `from` / `to`：ISO-8601 或 epoch 秒/毫秒
- `method`：HTTP 方法；TCP 记录为 `TCP`
- `transport`：`http` / `tcp`
- `status`：`new` / `interesting` / `confirmed` / `false_positive` / `ignored`
- `path`：路径包含
- `host`：Host 包含
- `q`：跨字段关键词
- `sort`：`newest` / `oldest`
- `limit`：最大 200，默认 50
- `offset`：分页偏移

优先使用 `tag` 和时间范围缩小结果。列表默认只返回摘要；不要对每条记录都请求详情，只在需要判断时取少量详情。

示例：

```bash
# 最近 TCP/gopher 回连
curl -sS -H "Authorization: Bearer ${SSRF_TOKEN}" \
  "${API}/requests?transport=tcp&limit=100"

# 找出来自指定网段、仍未研判的记录
curl -sS -H "Authorization: Bearer ${SSRF_TOKEN}" \
  "${API}/requests?ip=203.0.113.0/24&status=new&sort=newest&limit=100"

# 关键字查询
curl -sS -H "Authorization: Bearer ${SSRF_TOKEN}" \
  "${API}/requests?q=token&limit=50"
```

结果结构：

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

## 查看详情

```bash
curl -sS -H "Authorization: Bearer ${SSRF_TOKEN}" \
  "${API}/requests/42"
```

详情包含完整 headers、query、body、`transport`、`body_encoding`、`body_truncated`、tag、研判状态和备注。展示给用户前，默认不要主动展开 Cookie、Authorization、X-API-Key 等敏感值。

## 更新研判

需要 `triage` 范围。更新前先让用户确认，尤其是批量操作。

```bash
curl -sS -X PATCH \
  -H "Authorization: Bearer ${SSRF_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"status":"confirmed","note":"已复现，需要复核"}' \
  "${API}/requests/42"
```

带 tag 范围的 Token 只能更新范围内记录，不能修改 `tag`。

## 统计和导出

```bash
curl -sS -H "Authorization: Bearer ${SSRF_TOKEN}" "${API}/stats"

curl -sS -H "Authorization: Bearer ${SSRF_TOKEN}" \
  "${API}/requests/export?format=csv&tag=demo-001"
```

统计包含请求总数、独立 IP/UA/tag、状态分布、方法/transport 分布、Top tag/UA/path/IP 和时间序列。

## 结果如何汇报

- 先给总数和筛选条件，再给最重要的 3–5 条
- 每条至少包含：时间、方法/transport、路径、来源 IP、tag、研判状态
- 区分「已确认」「待研判」等状态，不要把所有记录都当成已确认问题
- 不要输出完整 Token、Cookie、Authorization 或大量原始 body
- 如果结果为 0，检查：tag 拼写、时间范围、Token 的 tag 范围、是否启用了 TCP 过滤
- 如果 API 返回 401/403，向用户说明缺少或失效的 Token / scope / tag 范围，不要尝试用管理员密码绕过
- 用户只说「看看最近日志」时，默认用 `sort=newest&limit=50` 并先摘要

## 边界和禁止事项

- 不主动调用 `DELETE` 删除记录
- 不主动吊销 Token，不修改管理员密码或系统运行配置
- 不创建 Token（Token 由用户在后台创建）
- 不绕过 Token 的 tag 范围
- 不把本地或远程真实数据复制到公开仓库、文档或截图
- 只处理用户明确授权的环境；不要把捕获日志用于未授权测试

## 标签和传输类型

- 请求 tag 从 `?tag=`、`X-SSRF-Tag` / `X-Tag`、`/t/<tag>/...` 提取；TCP 从首行路径/查询提取
- 响应 JSON 的 `response-marker` 是平台响应契约字段，默认 `ssrf-response-marker`，可在后台配置，不要把它当作某条请求的 tag
- `transport=tcp` 的记录是原始 TCP / gopher 回调，payload 在 `body`；二进制以 Base64 保存
