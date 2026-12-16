# ssrfctl CLI 参考

`ssrfctl` 是 SSRF Signal 的轻量 CLI，用于生成回调地址、发送测试探针、检索与研判回连记录。零第三方依赖，只需要 Python 3.9+。

## 用法

```bash
SKILL_DIR="${CLAUDE_SKILL_DIR:-$HOME/.agents/skills/ssrf-signal-0.2.0}"
CLI="$SKILL_DIR/scripts/ssrfctl.py"

python3 "$CLI" --help
python3 "$CLI" health
```

TAG 是相对固定的语义标签，不包含 `uuid4`；URL 默认包含一个 `uuid4` 随机段 `<url-id>`，也可以自己指定。例如：

```bash
TAG="ssrf-target"                            # 固定语义，不含 uuid4
URL_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
python3 "$CLI" probe-url --tag "$TAG" --url-id "$URL_ID"
python3 "$CLI" probe-url --tag "$TAG" --url-id my-fixed-id
python3 "$CLI" probe-url --path /probe        # 不带 tag，仍带随机 url-id
```

URL 默认随 `<url-id>` 随机，所以通常用 `list --tag "$TAG"` 搜索即可；查询时也提示查看最近 20 条。

`--config` 是全局参数，放在子命令之前：

```bash
python3 "$CLI" --config /path/to/config.json list --tag demo
```

也可用环境变量 `SSRF_SIGNAL_CONFIG` 指定配置。

## 发送顺序（重要）

1. `probe-url` 只生成回调 URL，**不发送、不产生记录**；URL 必选，tag 可选。
2. 把 URL 发给授权目标，或对接收器自测（`curl "$URL"` / `send-probe`）。
3. 发送之后再 `list` / `get`；`wait` 也必须在发送之后用，它在发送前不会产生结果。

## 配置加载

优先级从高到低：

1. `--config PATH`
2. `SSRF_SIGNAL_CONFIG`
3. `config.${SSRF_SIGNAL_ENV}.json`
4. `config.local.json`
5. `config.json`
6. `$HOME/.config/ssrf-signal/config.json`

`SSRF_SIGNAL_ENV` 也兼容 `SKILL_ENV`。例如：

```bash
SSRF_SIGNAL_ENV=dev python3 "$CLI" config
```

本机安装的 skill 可能预置 `config.json`（默认目标）和 `config.dev.json`（本地开发）；用 `SSRF_SIGNAL_ENV=dev` 切换本地。其他环境如果不带这些 profile，按上面的优先级自行创建配置即可。

配置示例：

```json
{
  "server": "https://ssrf.example.com",
  "admin_prefix": "/__ssrf",
  "token": "ssrf_...",
  "tcp_host": "",
  "tcp_port": 8880,
  "timeout": 15,
  "insecure": false
}
```

字段说明：

| 字段 | 必填 | 默认 | 说明 |
| --- | --- | --- | --- |
| `server` | 是 | - | 站点根地址，不含 `/__ssrf` |
| `admin_prefix` | 否 | `/__ssrf` | 后台/API 保留前缀 |
| `token` | 否 | 空 | API Token；查询需要 `read`，研判需要 `triage` |
| `tcp_host` | 否 | `server` 的 hostname | TCP / gopher 可直达的 IP 或主机名；域名经过网关时显式配置 |
| `tcp_port` | 否 | `8880` | TCP / gopher 回调端口 |
| `timeout` | 否 | `15` | HTTP 请求超时秒数 |
| `insecure` | 否 | `false` | 是否跳过 TLS 证书校验（仅内网自签证书） |

环境变量覆盖：`SSRF_SIGNAL_SERVER`、`SSRF_SIGNAL_TOKEN`、`SSRF_SIGNAL_ADMIN_PREFIX`、`SSRF_SIGNAL_TCP_HOST`、`SSRF_SIGNAL_TCP_PORT`、`SSRF_SIGNAL_TIMEOUT`、`SSRF_SIGNAL_INSECURE`。

字段语义、网关与 TCP 的差异见 [PRINCIPLES.md](PRINCIPLES.md)。

## 命令

### health

默认检查 HTTP health 和 TCP 端口连通性，不需要 Token：

```bash
python3 "$CLI" health
python3 "$CLI" health --json
python3 "$CLI" health --skip-tcp
```

默认会同时输出 HTTP 和 TCP 结果；`--json` 结构包含 `ok`、`http`、`tcp`。HTTP 或 TCP 任一失败时退出码为 2。TCP 只做 connect，不发 payload；接收端会忽略空的 TCP 连接，不产生日志。TCP 结果是从当前机器发起，失败可能只是当前网络/目标侧不可达；目标侧可达性需单独验证。

### config

显示生效配置、配置路径、profile 提示；Token 会脱敏：

```bash
python3 "$CLI" config
python3 "$CLI" config --json
```

### probe-url / url

只生成回调地址，不向接收器发请求、不产生记录。适合把地址注入目标参数。**URL 是 payload 的必选部分**，tag 可选；不要生成后直接 `wait`：

```bash
python3 "$CLI" probe-url --tag demo-001 --mode path --path /probe
python3 "$CLI" probe-url --tag demo-001 --mode query --path /
python3 "$CLI" probe-url --tag demo-001 --url-id my-fixed-id --mode path --path /probe
python3 "$CLI" probe-url --tag demo-001 --transport tcp --mode path --path /probe
python3 "$CLI" probe-url --tag demo-001 --transport tcp --tcp-host 203.0.113.10 --tcp-port 8880

# 不带 tag（仍带随机 url-id）
python3 "$CLI" probe-url --path /probe
```
HTTP 结果示例（`<url-id>` 默认 uuid4，也可用 `--url-id` 指定）：

```text
https://ssrf.example.com/t/demo-001/<url-id>/probe
https://ssrf.example.com/<url-id>/?tag=demo-001
https://ssrf.example.com/<url-id>/probe
```

TCP / gopher 结果示例：

```text
gopher://ssrf.example.com:8880/_/t/demo-001/<url-id>/probe
gopher://ssrf.example.com:8880/_/<url-id>/probe
```

注意：TCP 监听只捕获原始载荷，不是完整的 gopher 服务；TCP 地址会优先使用 `tcp_host` / `--tcp-host`，否则使用 `server` 的 hostname。HTTP 域名经过网关但 TCP 没有对应映射时，务必显式配置 `tcp_host`。

### send-probe / send

直接向接收器发一个探针，用于验证平台自身。`--tag` 可选：

```bash
python3 "$CLI" send-probe --tag demo-001
python3 "$CLI" send-probe --tag demo-001 --url-id my-fixed-id
python3 "$CLI" send-probe --tag demo-001 --mode query --path /
python3 "$CLI" send-probe --tag demo-001 --transport tcp --path /probe
python3 "$CLI" send-probe --tag demo-001 --transport tcp --tcp-host 203.0.113.10 --tcp-port 8880
python3 "$CLI" send-probe --path /probe       # 不带 tag，仍带随机 url-id
```

HTTP 成功时输出 `PROBE_OK`、请求 id、tag 和响应契约字段。需要把 `--json` 放在子命令后面。没有 tag 时输出的 tag 位置是 `-`。

### wait

轮询回连列表，直到出现匹配项。**`wait` 不会发送 payload**；只轮询已经捕获的记录，发送前调用一定没结果。`wait` 不是必须的；也可以发送后过一段时间直接 `list` 查询：

```bash
python3 "$CLI" wait --tag "$TAG" --timeout 60 --interval 2
python3 "$CLI" wait --tag "$TAG" --transport tcp --status new --timeout 60
python3 "$CLI" wait --from "$START" --timeout 60
python3 "$CLI" wait --tag "$TAG" --json
```

超时退出码为 2。筛选参数与 `list` 相同。没有 tag 时，至少加 `--from` 等条件，否则可能匹配历史记录。

### list / search

列出回连记录。默认 `--limit 20`；查询时除了按 tag 查，也建议看最近 20 条：

```bash
python3 "$CLI" list
python3 "$CLI" list --tag demo-001 --limit 20 --sort newest
python3 "$CLI" list --sort newest --limit 20
python3 "$CLI" list --ua Chrome --ip 203.0.113.0/24 --status new
python3 "$CLI" list --transport tcp --json
```

可用筛选项：

| 选项 | 说明 |
| --- | --- |
| `--tag` | 精确匹配请求 tag |
| `--ua` | User-Agent 包含 |
| `--ip` | IP 或 CIDR |
| `--ip-scope` | `client` / `remote` / `any` |
| `--from` / `--to` | ISO-8601 或 epoch |
| `--method` | HTTP 方法；TCP 为 `TCP` |
| `--transport` | `http` / `tcp` |
| `--status` | `new` / `interesting` / `confirmed` / `false_positive` / `ignored` |
| `--path` | 路径包含 |
| `--host` | Host 包含 |
| `--q` | 跨字段关键词 |
| `--sort` | `newest` / `oldest` |
| `--limit` | 1–200，默认 20 |
| `--offset` | 分页偏移 |

默认输出摘要表；`--json` 输出 API 原始结构。

### get / detail

查看单条详情：

```bash
python3 "$CLI" get 42
python3 "$CLI" get 42 --json
python3 "$CLI" get 42 --show-secrets
```

默认会遮罩 Cookie / Authorization / X-API-Key 等敏感请求头；需要完整原始数据时使用 `--json` 或 `--show-secrets`。展示给用户前仍应避免展开敏感值。

### triage / update

更新研判：

```bash
python3 "$CLI" triage 42 --status confirmed --note "已复现，需要复核"
python3 "$CLI" triage 42 --status interesting --tag demo-001
```

需要 Token 的 `triage` scope；带 tag 范围的 Token 不能修改范围外记录或修改 tag。

### stats

按筛选条件统计：

```bash
python3 "$CLI" stats
python3 "$CLI" stats --tag demo-001 --json
```

输出总数、独立客户端/UA/tag 数、transport/status/method 分布以及 Top tag/path/IP。

### export

导出 CSV 或 JSON：

```bash
python3 "$CLI" export --format csv --tag demo-001 --output demo.csv
python3 "$CLI" export --format json --status confirmed
```

不传 `--output` 时写到标准输出。

## 输出、退出码和错误

- `--json` 输出 API 原始 JSON，适合 Agent 继续处理。
- stdout 是人类可读表格或文本；错误写到 stderr。
- 退出码：`0` 成功，`2` 本 CLI/HTTP/配置错误，`130` 被中断。
- 401：Token 缺失、失效、过期或吊销。
- 403：Token 缺少 scope，或 tag_scope 不匹配。
- 404：id 或配置的 `admin_prefix` 不对。
- 没有 Token 时不要尝试管理员密码；让用户在 SSRF Signal 后台「访问令牌」创建 Token。

## 直接 API（备用）

CLI 底层使用的接口：

```text
GET    /__ssrf/health
GET    /__ssrf/api/v1/requests
GET    /__ssrf/api/v1/requests/{id}
PATCH  /__ssrf/api/v1/requests/{id}
GET    /__ssrf/api/v1/stats
GET    /__ssrf/api/v1/requests/export?format=csv|json
```

鉴权头：`Authorization: Bearer ssrf_...`（也兼容 `X-API-Key` 和 `Auth`）。

响应标记是平台响应契约的一部分，字段名为 `response-marker`；请求 tag 在记录里的字段名是 `tag` / `request_tag`。不要混淆。

## 建议的工作流

```bash
# 1. 先确认平台
python3 "$CLI" health

# 2. 固定语义 tag；URL 默认带随机 url-id，也可用 --url-id 指定
TAG="ssrf-target"
URL="$(python3 "$CLI" probe-url --tag "$TAG")"

# 3. 把 URL 注入授权目标并确认已发送（或自测 curl "$URL"）
#    发送后再查询；不要生成 URL 后直接 wait
python3 "$CLI" list --tag "$TAG" --json
python3 "$CLI" get <id> --json

# 需要阻塞等待时，确认发送后再用：
# python3 "$CLI" wait --tag "$TAG" --timeout 60

# 5. 需要时研判
python3 "$CLI" triage <id> --status interesting --note "待复核"

# 不带 tag 的替代方式：
# START=$(date +%s)
# python3 "$CLI" send-probe --path /probe
# python3 "$CLI" list --from "$START" --ua ssrfctl
```
