# ssrfctl 使用 Demo

以下是本地开发实例的流程示例（输出中的 tag/id 会随每次执行变化）。已安装的 skill 通常有：

- `config.json`：默认目标（当前部署环境）
- `config.dev.json`：本地开发实例

本地演示：

```bash
export SSRF_SIGNAL_ENV=dev
SKILL_DIR="${CLAUDE_SKILL_DIR:-$HOME/.agents/skills/ssrf-signal-0.2.0}"
CLI="$SKILL_DIR/scripts/ssrfctl.py"
```

## 1. 查看配置和健康状态

`health` 默认同时检查 HTTP health 和 TCP 端口连通性；`--skip-tcp` 可只检查 HTTP。

```bash
python3 "$CLI" config
python3 "$CLI" health
```

示例输出：

```text
config:       /Users/you/.agents/skills/ssrf-signal-0.2.0/config.dev.json
server:       http://127.0.0.1:8879
admin_prefix: /__ssrf
token:        ***configured***
tcp_host:     127.0.0.1
tcp_port:     8880
timeout:      10.0s
insecure:     False
profiles:     use SSRF_SIGNAL_ENV=<name> to select config.<name>.json
```

```text
HTTP:       ok (status=ok, version=2.0.0, http_port=8879)
TCP:        ok (127.0.0.1:8880)
uptime:     5s
http_port:  8879
tcp_port:   8880
server:     http://127.0.0.1:8879
tcp_host:   127.0.0.1
tcp_port:   8880
config:     /Users/you/.agents/skills/ssrf-signal-0.2.0/config.dev.json
```

## 2. 生成固定语义 tag 和带随机 URL id 的回调地址

TAG 是相对固定的语义标签，不包含 uuid4；URL 默认包含独立的 uuid4 `<url-id>`，也可以自己指定。`probe-url` 只生成 URL，不发送、不产生记录：

```bash
TAG="ssrf-demo"
URL_ID="a11310d6-2c45-4b1a-90c8-ffb62e196f73"
URL="$(python3 "$CLI" probe-url --tag "$TAG" --url-id "$URL_ID" --mode path --path /probe)"
echo "$TAG"
echo "$URL"
# 待发送的 payload 是 $URL；tag 只是可选标记
```

输出示例：

```text
ssrf-demo
http://127.0.0.1:8879/t/ssrf-demo/a11310d6-2c45-4b1a-90c8-ffb62e196f73/probe
```

如果要把回调地址注入授权目标，下一步应是让目标访问这个地址。

## 3. 先发送，再查询

发送 payload 二选一：把 `$URL` 注入授权目标；或对接收器自测。这里用 `send-probe` 自测（它内部生成并发送 URL）：

```bash
python3 "$CLI" send-probe --tag "$TAG" --url-id "$URL_ID" --mode path --path /probe
```

输出示例：

```text
PROBE_OK id=55 tag=ssrf-demo
response-marker: ssrf-response-marker
message:         SSRF test received
```

`wait` 不是必须的；发送后可以先做别的事，过一段时间直接查。不要在 `probe-url` 之后直接 `wait`：

```bash
python3 "$CLI" list --tag "$TAG" --json
python3 "$CLI" list --sort newest --limit 20 --json   # 同时看最近 20 条
python3 "$CLI" get 55 --json
```

`list --json` 的摘要：

```json
{
  "id": 55,
  "method": "GET",
  "path": "/t/ssrf-demo/a11310d6-2c45-4b1a-90c8-ffb62e196f73/probe",
  "client_ip": "127.0.0.1",
  "tag": "ssrf-demo",
  "status": "new",
  "transport": "http"
}
```

需要的话也可以轮询等待：

```bash
python3 "$CLI" wait --tag "$TAG" --timeout 15
```

## 4. 不带 TAG 发送

TAG 完全可以省略；记录里 tag 为空，用发送时间和其他字段查询：

```bash
START=$(date +%s)
python3 "$CLI" send-probe --path /probe --url-id demo-no-tag
sleep 1
python3 "$CLI" list --from "$START" --ua ssrfctl
```

输出示例：

```text
PROBE_OK id=56 tag=-
response-marker: ssrf-response-marker
message:         SSRF test received
```

```text
Total: 1 | showing 1-1 | limit=50 offset=0
    ID  TIME                 METHOD  TAG                 CLIENT IP        STATUS          PATH
--------------------------------------------------------------------------------------------------------------------
    56  2026-12-15 20:47:01  GET     -                   127.0.0.1        new             /demo-no-tag/probe
```

## 5. 研判

```bash
python3 "$CLI" triage 55 --status interesting --note "demo triage"
```

输出示例：

```text
updated request #55
status: interesting
tag:    ssrf-demo
note:   demo triage
```

## 6. 统计和导出

```bash
python3 "$CLI" stats --tag "$TAG"
python3 "$CLI" export --tag "$TAG" --format csv --output /tmp/ssrf-demo.csv
```

统计示例：

```text
total requests:   1
unique clients:   1
unique tag count: 1
unique UA count:  1
transports: {"http": 1}
statuses:   {"interesting": 1}
methods:    {"GET": 1}
top tags:
  ssrf-demo  (1)
top paths:
  /t/ssrf-demo/a11310d6-2c45-4b1a-90c8-ffb62e196f73/probe  (1)
top IPs:
  127.0.0.1  (1)
```

## 7. TCP / gopher 示例

```bash
TAG="ssrf-tcp"
URL_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
python3 "$CLI" probe-url --tag "$TAG" --url-id "$URL_ID" --transport tcp --mode path --path /probe
# gopher://127.0.0.1:8880/_/t/ssrf-tcp/<url-id>/probe

python3 "$CLI" send-probe --tag "$TAG" --transport tcp --path /probe
python3 "$CLI" wait --tag "$TAG" --transport tcp --timeout 15
```

TCP 监听只记录原始载荷；`gopher://` 地址用于交给目标发起连接，接收端不实现完整的 gopher 应答协议。HTTP 域名经网关而 TCP 有独立入口时，配置 `tcp_host`（或临时 `--tcp-host`）即可让生成的 gopher 地址使用该 IP。

## 8. 典型目标测试流程

```bash
TAG="ssrf-target"
URL_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"

# 生成 URL：这是 payload 的必选部分，但还没有发送；URL 带随机 url-id
URL="$(python3 "$CLI" probe-url --tag "$TAG" --url-id "$URL_ID" --mode path --path /probe)"

# 把 $URL 注入授权目标并确认目标已发出请求；或自测 curl "$URL"
# 发送之后再查询，不要生成 URL 后直接 wait
python3 "$CLI" list --tag "$TAG" --json

# 需要阻塞等待时，确认已发送后再用
python3 "$CLI" wait --tag "$TAG" --timeout 60 --interval 2

# 取回详情
python3 "$CLI" get <id> --json

# 需要时研判
python3 "$CLI" triage <id> --status interesting --note "待复核"
```

不要把完整 Token、Cookie、Authorization 或未授权目标的回连数据输出到公开记录。
