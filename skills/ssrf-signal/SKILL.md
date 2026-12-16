---
name: ssrf-signal
description: >
  SSRF Signal 回连日志平台的使用与测试。通过 ssrfctl CLI 或标准 payload 格式生成 HTTP / TCP(gopher) 回调地址、
  发送测试 payload（TAG 可选，URL 必选）、按 tag / UA / IP / 时间 / transport 检索日志、查看请求详情、
  查看统计、更新研判状态和导出。用于用户要求“测试 SSRF”“发送 payload”“看回连日志”
  “查某个 tag”“生成 callback / gopher 地址”“研判回连记录”或使用 SSRF Signal 环境时。
---

# SSRF Signal

先定位 CLI：

```bash
SKILL_DIR="${CLAUDE_SKILL_DIR:-$HOME/.agents/skills/ssrf-signal-0.2.0}"
CLI="$SKILL_DIR/scripts/ssrfctl.py"
```

配置与端点：

```bash
python3 "$CLI" config
python3 "$CLI" health
```

`health` 默认同时检查 HTTP 和 TCP 连通性；只检查 HTTP 用 `health --skip-tcp`。TCP 检查是从当前机器到 `tcp_host` 的 connect，失败可能只是当前网络/目标侧不可达，不代表服务必然异常；目标侧可达性需目标侧验证。本地开发用 `SSRF_SIGNAL_ENV=dev` 切换 profile。配置/Token 缺失时让用户在后台「访问令牌」创建，不要使用管理员密码。

## 1. 获取探针地址（payload 要求）

SSRF Signal 是回连接收器，不主动请求目标。**payload 必须是一个 URL（URL 必选）**。URL 默认包含一个 `uuid4` 随机段，也可以自己指定；tag 是相对固定的语义标签，**不包含 uuid4**，且可选。

用 `config` / `health` 得到的 `server`、`tcp_host`、`tcp_port` 自己构造：

```text
HTTP（tag 在路径）:
  <server>/t/<tag>/<url-id>/<path>

HTTP（tag 在 query）:
  <server>/<url-id>/<path>?tag=<tag>

HTTP（无 tag）:
  <server>/<url-id>/<path>

TCP / gopher（带 tag）:
  gopher://<tcp_host>:<tcp_port>/_/t/<tag>/<url-id>/<path>

TCP / gopher（无 tag）:
  gopher://<tcp_host>:<tcp_port>/_/<url-id>/<path>
```

- `<url-id>` 默认是 `uuid4`，也可以由模型自己生成或指定固定值（CLI 用 `--url-id`）。
- `<tag>` 是相对固定的语义标识，如 `ssrf-target` / `ssrf-selftest` / `ssrf-tcp`；不要包含 `uuid4`。tag 可选；一般用 `list --tag <tag>` 搜索。
- `<server>` 是站根地址，不含 `/__ssrf`；`<path>` 默认 `/`。
- `<tcp_host>` 为空时回退到 `server` 的主机名；HTTP 域名经过网关时在配置里设置 `tcp_host`。
- CLI 的 `probe-url` 只是辅助生成 URL，不发送、不产生记录；AI 可以按上面的模板自行拼接。

发送 payload：

```bash
# 1. 生成固定语义 tag 和带随机 id 的 URL（URL 必须真正发给目标）
TAG="ssrf-target"
URL_ID="$(python3 -c 'import uuid; print(uuid.uuid4())')"
URL="<server>/t/$TAG/$URL_ID/<path>"

# 2. 目标测试：把 $URL 注入授权目标的 SSRF 参数，由目标发出请求
#    接收器自测：直接请求这个 URL，或让 CLI 发一个探针
curl -sS "$URL"
# 或
python3 "$CLI" send-probe --tag "$TAG"

# 3. 发送之后再查询；不要在生成 URL 后直接 wait
python3 "$CLI" list --tag "$TAG" --json
```

`probe-url` / `send-probe` 不指定 `--url-id` 时每次生成不同的 uuid4；指定后可以复用同一个 URL id。`tag` 不随机，URL 的随机性来自 `<url-id>`。

## 2. 查询日志

查询时默认同时看两件事：按 tag 查，以及最近 20 条。最近 20 条用于发现无 tag 或其他回连，避免只盯 tag 漏掉结果：

```bash
python3 "$CLI" list --tag "<tag>"
python3 "$CLI" list --sort newest --limit 20
# 过滤条件可以组合；--json 给 Agent 解析
python3 "$CLI" list --ua "<ua>"
python3 "$CLI" list --ip "<ip-or-cidr>"
python3 "$CLI" list --from "<time>" --to "<time>"
python3 "$CLI" list --transport tcp --status <status>
python3 "$CLI" list --q "<keyword>" --json
python3 "$CLI" list --from "<time>"                      # 不带 tag 时按时间查
python3 "$CLI" get <id> --json
```

单条详情：`get <id>`；默认遮罩 Cookie / Authorization / X-API-Key 等敏感头，需要原始头用 `--show-secrets`。

完整筛选项、`status` 取值和分页参数见 [CLI.md](references/CLI.md)。

## 3. 统计查询

```bash
python3 "$CLI" stats
python3 "$CLI" stats --tag "<tag>" --json
python3 "$CLI" stats --from "<time>" --to "<time>"
```

统计包含总数、独立 IP/UA/tag、状态/transport/method 分布和 Top tag/path/IP。筛选项与 `list` 相同。

## 4. 其他信息

- **研判**（需要 `triage` 权限）：`python3 "$CLI" triage <id> --status <status> --note "<note>"`
- **导出**：`python3 "$CLI" export --tag "<tag>" --format csv --output "<file>"`
- **接收器自测**：`python3 "$CLI" send-probe --tag "<tag>"`（发送到接收器，不需要目标）
- **可选等待**：`python3 "$CLI" wait --tag "<tag>" --timeout <seconds>`；只在发送后使用
- **TCP / gopher**：配置 `tcp_host` / `tcp_port`；临时覆盖用 `--tcp-host <ip>`；TCP 监听只捕获原始载荷，不实现完整 gopher 应答
- **错误处理**：401/403 表示 Token 缺失、失效、scope 或 tag 范围不足；不要尝试管理员密码
- **安全边界**：只测试授权目标；不删除记录、不创建/吊销 Token、不修改管理员或系统配置；不输出 Token/Cookie/Authorization
- **原理/完整参数/实际示例**：[PRINCIPLES.md](references/PRINCIPLES.md)、[CLI.md](references/CLI.md)、[DEMO.md](references/DEMO.md)
