# xiaxiaozhi-local-proxy（可选独立本地代理插件）

本目录是 `xiaxiaozhi-autosign-bot` 的**完全独立、可选、零第三方依赖**（Node.js `>=20` 纯 ESM）本地 OpenAI 兼容代理插件，**不与根目录 Linux 签到机器人耦合**，不导入 `../../src/`，也不会在根目录 Docker 镜像中默认运行。

协议适配参考了 [Nana7mi0721/xiaxiaozhi](https://github.com/Nana7mi0721/xiaxiaozhi)（MIT）与厦小智桌面端 v1.6.17 打包结构分析，采用净室 AGPL-3.0-only 实现，并移除了上游参考中的全局共享状态与「按首条消息哈希 `conversationId` 导致无关对话碰撞」问题。

> **重要限制与安全提示（必读）**
> 1. **严格单用户**：厦小智桌面端 `127.0.0.1:18530` 内部 SQLite 的 `local_api_key` 与 `last_login_user` 均为全局单例（无用户隔离列），**严禁**将本插件部署为多人共享服务。
> 2. **免费平台模型无法在 Linux 原生运行**：`aq-gateway-*` 等限时福利/活动算力模型依赖本机运行中的 **Windows 厦小智桌面端**（`厦小智-runner.exe`，x64 GraalVM 原生镜像，监听 `127.0.0.1:18530`）。
> 3. **默认仅监听回环地址**：默认绑定 `127.0.0.1:18540`（避开桌面端 `18530` 及 `18531–18533` 本地辅助进程）。未显式设置 `LOCAL_PROXY_ALLOW_NON_LOOPBACK=true` 时，绑定 `0.0.0.0`、LAN IP 等非回环地址会在启动阶段直接拒绝。
> 4. **不记录敏感内容**：日志仅输出 JSON 元数据（方法、路径、状态码、路由、是否流式、耗时），绝不打印 prompt、模型回复、API Key 或上游 Token；上游请求禁用重定向（`redirect: "error"`）以防泄露 `Bearer` 凭证。

---

## Mode C 双模式说明（`LOCAL_PROXY_MODE`）

| 模式 | 适用场景 | 转发目标 | 是否需要运行 Windows 厦小智 |
| --- | --- | --- | --- |
| `local`（默认） | 调用免费/活动算力 `aq-gateway-*` 模型 | `LOCAL_PROXY_UPSTREAM_URL`（默认 `http://127.0.0.1:18530`） | **是** |
| `hangyan` | 调用已开通个人套餐的 `lingxi-hangyan-*` 模型 | `HANGYAN_BASE_URL`（默认 `https://ai.soho.komect.com/ai/llm/gw/v1`） | 否（直接 HTTPS 透传，Linux/Windows 均可） |
| `auto` | 同时使用两类模型 | `lingxi-hangyan-*` 走 `hangyan`（需配置 Key，否则返回 `503`），其余走 `local` | 仅调用 `local` 模型时需要 |

---

## 快速开始（Windows PowerShell 示例）

1. 在 Windows 上启动并登录官方厦小智桌面端（默认监听 `127.0.0.1:18530`），在「我的空间 > 令牌管理」创建一个本地访问令牌。
2. 无需 `npm install`，直接用 Node.js 20+ 启动：

```powershell
cd plugins\local-proxy

# 1) local 模式（默认，对接本机 18530）
$env:LOCAL_PROXY_MODE = "local"
$env:LOCAL_PROXY_UPSTREAM_KEY = "<你的厦小智本地令牌>"
# 可选：为客户端访问 18540 增加静态 Bearer 校验
$env:LOCAL_PROXY_API_KEY = "<自定义本地密钥>"
node src/index.mjs
```

```powershell
# 2) auto 模式（同时开启个人套餐 Hangyan 透传）
$env:LOCAL_PROXY_MODE = "auto"
$env:LOCAL_PROXY_UPSTREAM_KEY = "<你的厦小智本地令牌>"
$env:HANGYAN_API_KEY = "<你的航研个人套餐令牌>"
node src/index.mjs
```

```bash
# 3) hangyan 模式（纯个人套餐直连，可在 Linux/macOS 运行）
cd plugins/local-proxy
LOCAL_PROXY_MODE=hangyan HANGYAN_API_KEY="<你的航研个人套餐令牌>" node src/index.mjs
```

验证健康检查：

```bash
curl http://127.0.0.1:18540/health
```

---

## OpenAI 兼容客户端配置

- **Base URL**：`http://127.0.0.1:18540/v1`
- **API Key**：若设置了 `LOCAL_PROXY_API_KEY` 则填写该值；未设置时在多数 SDK 中填任意占位字符串即可。
- **支持接口**：
  - `GET /health`（回环状态，不含密钥）
  - `GET /v1/models`
  - `POST /v1/chat/completions`（支持 `stream: true` SSE，附带 `X-Accel-Buffering: no`，以及 `stream: false` JSON）

Python `openai` SDK 示例：

```python
from openai import OpenAI

client = OpenAI(
    base_url="http://127.0.0.1:18540/v1",
    api_key="your-local-proxy-key",
)

resp = client.chat.completions.create(
    model="aq-gateway-deepseek-v4-flash_xiamendx",
    messages=[{"role": "user", "content": "你好"}],
    stream=False,
)
print(resp.choices[0].message.content)
```

---

## 环境变量一览

完整模板见 [`.env.example`](./.env.example)。

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `LOCAL_PROXY_HOST` | `127.0.0.1` | 监听地址（非回环默认拒绝） |
| `LOCAL_PROXY_PORT` | `18540` | 监听端口 |
| `LOCAL_PROXY_ALLOW_NON_LOOPBACK` | `false` | 显式设为 `true` 才允许非回环监听（不推荐） |
| `LOCAL_PROXY_API_KEY` | 空 | 可选；设置后 `/v1/*` 校验 `Authorization: Bearer`（SHA-256 + `timingSafeEqual`） |
| `LOCAL_PROXY_MODE` | `local` | `local` / `hangyan` / `auto` |
| `LOCAL_PROXY_UPSTREAM_URL` | `http://127.0.0.1:18530` | 本地厦小智后端地址（非回环默认拒绝） |
| `LOCAL_PROXY_ALLOW_REMOTE_UPSTREAM` | `false` | 显式设为 `true` 才允许非回环 `LOCAL_PROXY_UPSTREAM_URL` |
| `LOCAL_PROXY_UPSTREAM_KEY` | 空 | 可选；厦小智本地访问令牌（作为 `Bearer` 发往 `18530`） |
| `LOCAL_PROXY_HISTORY_MODE` | `auto` | `auto` / `full` / `last_user`（见下文会话隔离说明） |
| `HANGYAN_BASE_URL` | `https://ai.soho.komect.com/ai/llm/gw/v1` | Hangyan 网关基地址（也支持仅填 `https://ai.soho.komect.com`） |
| `HANGYAN_API_KEY` / `HANGYAN_TOKEN` | 空 | Hangyan 个人套餐 Bearer 令牌 |
| `LOCAL_PROXY_HANGYAN_STRIP_PREFIX` | `true` | 转发至 Hangyan 时去掉 `lingxi-hangyan-` 前缀 |
| `LOCAL_PROXY_ALLOW_INSECURE_HANGYAN` | `false` | 仅测试时允许非回环明文 `http://` Hangyan 地址 |
| `LOCAL_PROXY_MODELS` | 空 | 逗号分隔的附加模型 ID，合并到 `/v1/models` |
| `LOCAL_PROXY_MAX_BODY_BYTES` | `2097152` | 请求体上限（默认 2 MiB，超限返回 `413`） |
| `LOCAL_PROXY_TIMEOUT_MS` | `120000` | 对话上游超时毫秒数（默认 120s） |
| `LOCAL_PROXY_MODELS_TIMEOUT_MS` | `5000` | `/v1/models` 上游探测超时毫秒数（默认 5s） |

---

## 会话隔离与 `18530` 端点说明

- **会话 ID 隔离**：
  - 未传入显式会话头时，每次请求生成独立随机 UUID（`xxz-lp-<uuid>`），**绝不对首条消息文本做哈希**，两条都以“你好”开头的独立对话不会串话。
  - 若调用方显式传入 `x-session-id` / `x-conversation-id` / `x-thread-id` / `x-xiaxiaozhi-session-id` 或请求体 `conversation_id`，则按 `SHA-256` 派生稳定 `conversationId`。
  - `LOCAL_PROXY_HISTORY_MODE=auto` 下：无显式会话头时发送完整标准化 `messages`；有显式会话头时仅发送 `system` + 最新 `user`（或尾部工具结果），避免与 `18530` 本地持久化会话重复拼接。若某版本 `18530` 行为不同，可手动切为 `full` 或 `last_user`。
- **对运行中 Windows v1.6.17 客户端的依赖说明**（以下路径对照 `Nana7mi0721/xiaxiaozhi` 与 v1.6.17 打包结构整理，具体响应细节仍取决于本机运行的桌面端版本）：
  - `POST /api/local/chat/stream`（流式对话，SSE，需本机 `18530` 与有效本地令牌）
  - `POST /api/local/chat/block`（非流式对话，JSON，需本机 `18530` 与有效本地令牌）
  - `GET /api/desktop/models/options`（模型列表探测；v1.6.17 中该接口通常要求桌面端 MAC 签名，若返回 `401` 或不可达，本插件会自动回退到内置静态列表与 `LOCAL_PROXY_MODELS`，不阻塞启动）

---

## 自检与测试

```bash
cd plugins/local-proxy
npm run check
npm test
```

## 许可证

本插件遵循仓库根目录的 **AGPL-3.0-only** 许可证。
