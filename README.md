# xiaxiaozhi-autosign-bot

这是一个给 **厦小智（`fxz.cmfj-ai.com`）** 用的独立 QQ 自动签到与额度查询机器人，基于 **Node.js 20+（纯 ESM，不用编译）** 和 **NapCat（OneBot v11 WebSocket）**。把它丢在 Linux 服务器（或 Docker）上，就能每天定时帮自己和群友自动签到领算力、在群里发脱敏汇总、私聊查余额。

> **先说清楚：本项目是开源的社区非官方工具**，与厦门大学、福建移动、厦小智及航研平台没有任何官方关系，仅供个人学习与自用。

---

## 1. 它能做什么 / 不能做什么

**能做什么：**
- **多人独立自动签到**：任何人都能私聊机器人绑定自己的厦小智账号（没有“仅管理员可用”的门槛），按 `Asia/Shanghai` 时区每天定时签到（默认 `08:10`，带随机抖动），账号之间完全隔离。
- **群里发脱敏战报**：签到完成后可自动把结果发到指定 QQ 群（若未配置 `CHECKIN_NOTIFY_GROUPS`，则改为私聊发给每位参与签到的用户）；群友也能随时发 `/xxz` 或 `/xxz sign` 查看今日汇总——只显示脱敏后的 QQ 号（如 `123***89`），绝不露手机号、学号或 Token。
- **私聊查状态与管理**：查看活动算力余额、今日签到资格、本月 Token 用量、会话有效期、开关自动签到，以及（如果你自己买了航研个人付费包）获取官方直连地址和凭证。
- **可选的本机代理插件**：仓库里的 `plugins/local-proxy/` 是一个**完全独立、默认不打包进 Docker 镜像**的小插件，方便你在自己电脑上把厦小智封装成 OpenAI 兼容接口（`http://127.0.0.1:18540/v1`）。

**不能做什么（别抱错期待）：**
- **不能**当成“云端多人共享免费模型反代”。根目录的 Linux 机器人**不转发任何大模型对话**；免费 `aq-gateway-*` 平台模型依赖官方 Windows 桌面端（`127.0.0.1:18530`），在 Linux 上无法原生跑起来。

---

## 2. 核心特点

- **真正的多用户隔离**：按 QQ 号独立存储、独立加锁、独立请求状态，没有全局 `lastLogin` 之类的串号隐患。
- **凭证本地加密存放**：所有会话和可选的 CAS 凭据都放进 `accounts.enc.json`，用 `AES-256-GCM` 加密、权限 `0600` 原子写入；明文手机号**绝不落盘**。
- **极轻、零编译**：运行时只依赖一个纯 JS 包 `ws`，不用装 Rust/Python/C++ 编译工具链，Docker 容器内存上限 `128m` 就够跑。
- **NapCat 双模式直连**：正向 WebSocket（`forward`）和反向 WebSocket（`reverse`）都支持，带 `Authorization: Bearer` 常量时间校验、心跳保活和断线指数退避重连。
- **可选校园网 SOCKS5H 分流**：配置 `XMU_SOCKS5_PROXY` 后，校园网主机——`*.xmu.edu.cn` / `xmu.edu.cn`（统一身份认证）与厦小智上游 `fxz.cmfj-ai.com`——会走代理（代理挂了直接报错，绝不偷跑直连）；`ai.soho.komect.com` 等其余域名永远公网直连。
- **插件彻底解耦**：`plugins/local-proxy/` 零第三方依赖、不导入根目录任何代码，想用就单独启动，不用就完全当它不存在。

---

## 3. 目录结构与模块分工

根目录的 **Linux 签到机器人** 与 `plugins/local-proxy/` **100% 解耦**（`.dockerignore` 已忽略 `plugins`，`Dockerfile` 也不会复制它）：

```text
xiaxiaozhi-autosign-bot/
├── src/                        # 核心 Linux 机器人（Node.js 20+ 纯 ESM）
│   ├── index.mjs               # 入口：组装配置、存储、客户端、定时任务与 /health
│   ├── config.mjs              # 环境变量读取与严格校验
│   ├── onebot.mjs              # NapCat OneBot v11 正向/反向 WS 适配
│   ├── commands.mjs            # /xxz 命令路由（私聊/群聊分离、隐私保护）
│   ├── crypto-store.mjs        # AES-256-GCM 加密账本 + 30 天脱敏签到日志
│   ├── redact.mjs              # 日志与错误消息脱敏器
│   ├── proxy-agent.mjs         # 纯 JS socks5h:// 代理（分流 xmu.edu.cn 与厦小智上游）
│   ├── scheduler.mjs           # Asia/Shanghai 每日定时器 + CAS 提前静默续期
│   └── xiaxiaozhi/             # 厦小智与厦大 CAS 协议层
│       ├── constants.mjs       # 接口路径、公钥与常量
│       ├── rsa.mjs             # 手机号 RSA-PKCS1 v1.5 加密
│       ├── mac.mjs             # HMAC-SHA256 请求签名（支持 full/stripped）
│       ├── cas.mjs             # 厦大 IDS 登录、严格同源 CookieJar 与 OAuth 换取
│       ├── client.mjs          # 短信/SSO/微信二维码/查询/领取/航研接口封装
│       └── checkin.mjs         # 单账号互斥锁、幂等键与每日批量签到
├── scripts/
│   ├── smoke-step0.mjs         # 独立 Step 0 实测探针（短信 / SSO + 微信扫码）
│   └── check-privacy.mjs       # 仓库隐私与密钥规范扫描脚本
├── deploy/linux/
│   ├── xiaxiaozhi-autosign-bot.service  # Linux systemd 服务模板
│   └── napcat-onebot-example.json       # NapCat 正向/反向 WS 配置示例
├── test/                       # 根目录单元测试（node --test，零外网请求）
├── plugins/local-proxy/        # 【可选独立插件】单用户本机 OpenAI 兼容代理（零依赖）
│   ├── package.json
│   ├── .env.example
│   ├── README.md
│   ├── src/
│   └── test/
├── Dockerfile                  # 仅打包核心 Linux 机器人（node:20-alpine，非 root）
├── docker-compose.yml          # 加固版 Docker Compose（不含 VPN）
├── docker-compose.vpn.yml      # 可选叠加：挂载自建 xmu_secure_link SOCKS5H 侧车
├── .env.example                # 完整环境变量模板
├── LICENSE                     # GNU AGPL-3.0-only 全文
└── NOTICE                      # 协议参考致谢与免责声明
```

---

## 4. 从零开始部署教程

### 4.1 环境准备

你需要：
1. **一台能上网的 Linux 主机**，装好 **Docker + Docker Compose**（推荐），或者 **Node.js `>= 20`**（裸机部署）。
2. **一个已经跑起来的 NapCat（OneBot v11）**，用来收发 QQ 消息。
3. **什么时候需要校园网 VPN / SOCKS5，什么时候不需要？**
   - **`ai.soho.komect.com`（航研）**：公网直接能连，**不需要**校园网代理。**`fxz.cmfj-ai.com`（厦小智）**：默认公网直连即可，但上游对来源 IP 有白名单，部分云服务器/非福建 IP 会拿到 `403`，此时配置 `XMU_SOCKS5_PROXY` 走校园网即可（分流见下表）。
   - **只用 `/xxz sso` 浏览器登录**：登录跳转是在**用户自己的浏览器**里完成的，服务器通常也不需要校园网代理（用户自己在手机/电脑上能打开 `ids.xmu.edu.cn` 就行）。
   - **用 `/xxz login <学工号> <密码>`（或需要服务器自动静默续期）**：服务器本身会去访问 `ids.xmu.edu.cn`。如果你的服务器在公网直接能打开 `ids.xmu.edu.cn` 登录页，也不用配；**如果服务器被校园网策略拦住或你想统一走校内出口**，再配 `XMU_SOCKS5_PROXY` 或使用 `docker-compose.vpn.yml`。

配置 `XMU_SOCKS5_PROXY` 后，机器人按下表对目标域名分流（代理不可达时直接报错，绝不偷跑直连）：

| 目标域名 | 是否走校园网隧道 | 原因 |
| --- | --- | --- |
| `*.xmu.edu.cn` / `xmu.edu.cn` | ✅ 走代理 | 统一身份认证（SSO/CAS）通常仅校园网可达 |
| `fxz.cmfj-ai.com`（厦小智上游） | ✅ 走代理 | 上游 nginx 按源 IP 白名单放行，非校园 IP 访问 `/fee-meter-service/*`、`/uni-interface-service/*` 会返回静态 `403` |
| `ai.soho.komect.com`（航研）及其他域名 | ❌ 直连 | 公网可达，无需校园网 |

> **重要提醒（部署前先测一下 `/fee-meter-service/` 连通性）**  
> 部分云服务器或非福建地区的 IP 访问 `https://fxz.cmfj-ai.com/fee-meter-service/*` 时，会被上游 nginx 直接拦截并返回静态 **`HTTP 403`** 页面（同时 `/uni-interface-service/*` 的登录、微信二维码和绑定可能仍然正常，导致出现“**能登录绑定成功，但查余额和签到报 403**”的现象）。  
> 部署前建议在目标主机先跑一行检查命令：
> ```bash
> curl -s -o /dev/null -w "%{http_code}\n" https://fxz.cmfj-ai.com/fee-meter-service/assistant/activity/power/config
> ```
> - 返回 **`401`**：网络可达、未被拦截（未携带凭据的正常鉴权提示），**可以正常部署使用**。
> - 返回 **`403`**：当前出口 IP 被上游拦截。请改部署在允许访问的本地主机、校园网或福建地区节点；**或配置 `XMU_SOCKS5_PROXY`（或使用 `docker-compose.vpn.yml`）走校园网**——本仓库会把 `fxz.cmfj-ai.com` 也送进 SOCKS5H 隧道。

### 4.2 准备 `.env` 配置文件

先克隆仓库并复制一份配置模板：

```bash
git clone https://github.com/xmdongju/xiaxiaozhi-autosign-bot.git
cd xiaxiaozhi-autosign-bot
cp .env.example .env
```

生成两个随机密钥（一个用来加密本地凭证，一个用来和 NapCat 互相验明正身）：

```bash
# 生成 32 字节主密钥（64 位十六进制）-> 填到 XXZ_MASTER_KEY
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
# 没有本机 Node 也可以用：openssl rand -hex 32

# 生成 OneBot 通信密钥 -> 填到 ONEBOT_ACCESS_TOKEN（NapCat 那边填同一个）
node -e "console.log(require('node:crypto').randomBytes(24).toString('base64url'))"
```

用编辑器打开 `.env`，至少把 `XXZ_MASTER_KEY`、`ONEBOT_MODE`、`ONEBOT_WS_URL`（或监听地址/端口）和 `ONEBOT_ACCESS_TOKEN` 填好，并收紧权限：

```bash
chmod 600 .env
```

### 4.3 方式一：Docker Compose 部署（推荐）

#### 普通版（不需要 VPN 侧车）

容器内以非 root 的 `node` 用户（UID/GID `1000`）运行，先把数据目录建好并给足权限：

```bash
mkdir -p ./data && chown 1000:1000 ./data
docker compose up -d --build
```

默认 `docker-compose.yml` 已经做了加固：只读根文件系统（`read_only: true`）、丢弃全部 Linux Capabilities（`cap_drop: [ALL]`）、`no-new-privileges:true`、`/tmp` 独立 `tmpfs`（`16m`）、内存上限 `128m`，以及容器内 `127.0.0.1:8080/health` 健康检查（会覆盖 `.env` 里的 `DATA_DIR=/data` 和 `HEALTH_PORT=8080`）。

> **提示**：如果 NapCat 在另一个 Docker 容器里，请把两者挂到同一个外部 Docker 网络（取消 `docker-compose.yml` 底部 `networks` 注释，例如 `napcat_net`）；如果 NapCat 跑在宿主机，可用 `127.0.0.1:8081:8081` 映射反向 WS，切勿直接把 `8081` 暴露到公网。

#### 可选 VPN 叠加版（`docker-compose.vpn.yml`）

如果你需要让服务器通过 SOCKS5H 出口访问校园网（`*.xmu.edu.cn` 统一身份认证与 `fxz.cmfj-ai.com` 厦小智），仓库提供了 `docker-compose.vpn.yml` 模板，对接你自己从上游 **[XMU-MoYu-Club/xmu_secure_link](https://github.com/XMU-MoYu-Club/xmu_secure_link)**（或兼容的 SOCKS5H 代理）构建的侧车镜像（默认镜像名 `local/xmu-secure-link:latest`，可通过 `SECURELINK_IMAGE` 修改）：

```bash
# 1. 创建被 gitignore 忽略的 .env.vpn，填入你自建 xmu_secure_link 镜像所需的 VPN 环境变量
# 2. 叠加启动（会自动给机器人注入 XMU_SOCKS5_PROXY=socks5h://securelink:1080）
docker compose -f docker-compose.yml -f docker-compose.vpn.yml up -d --build
```

侧车通过内部网络 `vpn_internal` 对外不暴露端口，机器人把校园网主机——`*.xmu.edu.cn` / `xmu.edu.cn` 与 `fxz.cmfj-ai.com`——送进去，其余域名依旧直连。注意：侧车自身的域名白名单（如 `xmu_secure_link` 的 `XMU_VPN_DOMAINS`）也要包含 `fxz.cmfj-ai.com`，否则隧道不会代为转发。

### 4.4 方式二：Linux 裸机 + systemd 部署

不想用 Docker 的话，确保系统装了 Node.js `>= 20`：

```bash
sudo mkdir -p /opt/xiaxiaozhi-autosign-bot
sudo cp -r . /opt/xiaxiaozhi-autosign-bot/
cd /opt/xiaxiaozhi-autosign-bot
sudo npm ci --omit=dev --ignore-scripts

# 创建无登录 shell 的专用系统用户与数据目录
sudo useradd --system --home-dir /opt/xiaxiaozhi-autosign-bot --shell /usr/sbin/nologin xxzbot
sudo mkdir -p /opt/xiaxiaozhi-autosign-bot/data
sudo chmod 600 /opt/xiaxiaozhi-autosign-bot/.env
sudo chown -R xxzbot:xxzbot /opt/xiaxiaozhi-autosign-bot

# 安装并启动 systemd 服务
sudo cp deploy/linux/xiaxiaozhi-autosign-bot.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now xiaxiaozhi-autosign-bot
sudo systemctl status xiaxiaozhi-autosign-bot
```

> **如果只是手动前台测试**：本程序不依赖 `dotenv`，裸机直接跑请用 Node 20.6+ 自带的 `--env-file`：
> ```bash
> node --env-file=.env src/index.mjs
> ```

### 4.5 对接 NapCat（正向 WS vs 反向 WS 怎么选？）

大白话区别就是**“谁主动去连谁”**，二选一即可，完整片段见 [deploy/linux/napcat-onebot-example.json](deploy/linux/napcat-onebot-example.json)：

- **正向 WS（`ONEBOT_MODE=forward`，默认，最简单）**：NapCat 开端口当服务端，**机器人主动去连 NapCat**。
  - 在 NapCat 的 `websocketServers` 里启用一条（如 `127.0.0.1:3001`，`messagePostFormat: "string"`，`token: "your-secret-token"`）。
  - 机器人 `.env` 填 `ONEBOT_MODE=forward`、`ONEBOT_WS_URL=ws://127.0.0.1:3001`（同 Docker 网络填 `ws://napcat:3001`）、`ONEBOT_ACCESS_TOKEN=your-secret-token`。
- **反向 WS（`ONEBOT_MODE=reverse`）**：**机器人开端口当服务端**，NapCat 主动来连。适合 NapCat 在另一侧、或者你习惯把所有机器人集中在同一网段让 NapCat 统一拨号的场景。
  - 机器人 `.env` 填 `ONEBOT_MODE=reverse`、`ONEBOT_LISTEN_HOST=127.0.0.1`（同 Docker 网络填 `0.0.0.0`，**不要映射公网端口**）、`ONEBOT_LISTEN_PORT=8081`、`ONEBOT_ACCESS_TOKEN=your-secret-token`。
  - 在 NapCat 的 `websocketClients` 里启用一条，指向 `ws://127.0.0.1:8081`（或 `ws://xiaxiaozhi-bot:8081`），填同一个 `token`。

> 两种模式都走 `Authorization: Bearer <ONEBOT_ACCESS_TOKEN>` 校验；`token` 不对会直接返回 `401`。

### 4.6 验证是否跑起来了

**Docker 版：**

```bash
docker compose ps
docker compose exec xiaxiaozhi-bot node -e "fetch('http://127.0.0.1:8080/health').then(r=>r.text()).then(console.log)"
```

看到 `status: "ok"` 且 `"onebotConnected": true` 就说明机器人和 NapCat 已经连上了：

```json
{"status":"ok","onebotMode":"forward","onebotConnected":true,"nextCheckinAt":"2026-12-18T00:10:00.000Z"}
```

**裸机 / systemd 版**：在 `.env` 里设 `HEALTH_PORT=8080` 后重启，然后 `curl http://127.0.0.1:8080/health`；看日志用 `journalctl -u xiaxiaozhi-autosign-bot -f`。

最后，用你的 QQ **私聊**机器人发一句 `/xxz`，收到“尚未绑定厦小智（fxz.cmfj-ai.com）账号”的提示，就说明一切就绪。

---

## 5. 如何登录与绑定账号

以下登录操作**全部必须在 QQ 私聊里发**，在群里发会被直接拦下并提醒你撤回。

### 方式 1（最省事）：`/xxz login <学工号> <密码>`

适合你自己部署、或者信任服务器管理员，且希望**会话过期时自动静默续期**（不用每隔几天重新点链接）的用户。

1. 私聊发送：
   ```text
   /xxz login 20250000000001 你的密码
   ```
   - 支持密码里带空格（比如 `my  pass word`），也支持常见符号。
2. 机器人会自动走厦大统一身份认证（CAS），并**默认自动同意** `ids.xmu.edu.cn` 对厦小智的 OAuth 2.0 授权确认（后续自动续期同样如此；若希望手动在浏览器点确认，请用下方 `/xxz login sso`）：
   - **如果你以前绑定过厦小智**：直接登录成功，并把会话与 CAS 凭据一起加密保存。
   - **如果你是第一次登录（尚未绑定手机号，状态 `NEED_PHONE`）**：机器人会**立刻发给你一张微信二维码**。用微信扫码点确认后，**机器人会自动轮询并完成绑定**（如未自动触发，可手动回 `/xxz bind`；二维码过期可重新登录或发 `/xxz refresh`）。
   - **首次绑定成功后，机器人还会顺手帮你签一次今日签到**（如果顺手签到失败，不会影响已保存的绑定，稍后发 `/xxz sign` 重试即可）。
3. **发完建议立刻撤回那条带密码的 QQ 消息**，虽然机器人不会记日志，但 QQ 自己的聊天记录里会留痕。
4. 之后随时可以发 `/xxz logout` 连同厦小智会话和全部 CAS 凭据一起清空（若只想清 CAS 凭据并保留会话，见下方兼容/高级指令中的 `/xxz clearpwd`）。

### 方式 2（不想发密码 / 遇到验证码）：`/xxz login sso` 浏览器登录

如果你不想把密码交给机器人，或者账密登录触发了统一身份认证验证码，用这个：

1. 私聊发送 `/xxz login sso`，机器人会给你一条授权链接（约 5 分钟有效）。
2. 在**同一个浏览器窗口**里打开它（不要中途换浏览器或切无痕，否则会丢掉 `fxz.cmfj-ai.com` 的回调 Cookie），完成厦大统一身份认证。
3. 认证完后，如果浏览器最后跳到了类似 `http://127.0.0.1:18530/api/desktop/auth/enterprise/oauth/relay?completion=...` 的“无法访问此网站”页面，**别慌，这是正常现象！** 直接把地址栏完整链接复制出来发给机器人：
   ```text
   /xxz login http://127.0.0.1:18530/.../relay?completion=...
   ```
   （机器人不会去连 `127.0.0.1`，也不会打印或回显你的令牌，只会安全提取 `completion` 参数。）
4. 如果提示首次需要绑定，按提示用微信扫码确认即可自动完成绑定（首次绑定同样会顺手帮你签一次今日签到）。

> **两条最容易踩坑的醒目提示：**
> 1. **非中国移动号码（电信 / 联通）必须用微信扫码绑定！** 厦小智官方短信接口**只支持中国移动号**。电信/联通发短信收到报错 `40109`（非移动号码请微信扫码绑定/登录）或 `104102`（当前仅支持中国移动手机号使用）**属于正常现象**，直接用微信扫码即可。
> 2. **打不开 `fxz.cmfj-ai.com` 怎么办？** 如果你的手机或电脑开了代理/梯子导致 `fxz.cmfj-ai.com` 报错、超时或白屏，请把 `fxz.cmfj-ai.com` 设为**直连（DIRECT）**，或者切到手机流量打开。

---

## 6. 指令速查表

命令前缀默认为 `/`，可通过 `COMMAND_PREFIX` 修改。**所有子命令严格为小写 ASCII（没有中文别名）**，消息里的 `@机器人` 等 CQ 码会自动剥离。日常只需要记住 **6 个主命令**：

### 群聊指令（仅安全命令）

| 指令 | 说明 | 隐私说明 |
| --- | --- | --- |
| `/xxz` 或 `/xxz sign` | 立即查看今日签到汇总（**不会**在群里触发签到） | 仅显示脱敏 QQ 号与状态/额度 |
| `/xxz help` | 显示群聊帮助 | 无敏感信息 |

> 在群里发送任何敏感指令（包括 `/xxz login ...`、`/xxz on`、`/xxz off`、`/xxz logout`、`/xxz hangyan` 以及下方所有兼容/高级敏感指令），机器人都会**立刻拒绝并提示转私聊、尽快撤回**，且**不会把参数写进日志或回显到群里**。

### 私聊主命令（6 个）

| 指令 | 说明 | 隐私说明 |
| --- | --- | --- |
| `/xxz` | 查看余额、累计领取/消耗、今日签到资格、本月 Token 用量、会话有效期与自动签到状态（未绑定时提示 `/xxz login`） | 仅回复本人 |
| `/xxz login` | 登录绑定：支持 `/xxz login <学工号> <密码>`（含空格密码、自动续期、首次自动发微信二维码）、`/xxz login sso`（浏览器免存密码）、`/xxz login <回调链接或令牌>`；直接发 `/xxz login` 查看简短用法 | AES-256-GCM 加密存盘；建议发完撤回；绝不记日志 |
| `/xxz sign` | 立即为**自己**执行一次签到 | 记录脱敏审计日志 |
| `/xxz on` / `/xxz off` | 开启或关闭每日自动签到 | 仅影响本人账号 |
| `/xxz logout` | 删除本地加密保存的厦小智会话与**全部** CAS 凭据，并清理临时状态 | 彻底删除该 QQ 的加密记录 |
| `/xxz hangyan` | 获取航研个人付费包直连地址（`https://ai.soho.komect.com/ai/llm/gw/v1`）与个人 API Key | **不经 VPS 代理**，切勿转发群聊 |

<details>
<summary>兼容旧指令与高级备用指令（均向后兼容保留）</summary>

以下旧版与兜底指令依然可用，但不再在主帮助里刷屏；除 `checkin`、`report` 外均**仅限私聊**：

- `/xxz status`：等同私聊 `/xxz`
- `/xxz checkin` / `/xxz report`：群聊查看今日脱敏汇总；私聊 `checkin` 签到、`report` 查看汇总
- `/xxz loginpwd <学工号> <密码>`：等同 `/xxz login <学工号> <密码>`
- `/xxz clearpwd`：仅清除已保存的加密 CAS 学工号、密码与 CAS TGC（保留当前厦小智会话）
- `/xxz sso`：等同 `/xxz login sso`
- `/xxz sso done [回调链接或令牌]`：浏览器授权后手动领取会话
- `/xxz sso qr` / `/xxz qr`：手动重新拉取微信扫码绑定二维码
- `/xxz sso refresh` / `/xxz refresh`：刷新当前微信绑定二维码
- `/xxz sso bind` / `/xxz bind`：自动轮询未触发时的手动绑定兜底
- `/xxz sso cancel` / `/xxz cancel`：取消进行中的 SSO 登录
- `/xxz sso sms <手机号>` + `/xxz sso code <6位数字>`：首次绑定时的中国移动短信兜底（手机号仅存内存，不落盘）
- `/xxz sms <手机号>` + `/xxz code <6位数字>`：已绑定中国移动号码的直接短信登录（手机号仅存内存 5 分钟，最多重试 3 次）

</details>

---

## 7. 环境变量完整说明表

与 [`.env.example`](.env.example) 和 `src/config.mjs` 保持 100% 一致：

| 变量名 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `XXZ_MASTER_KEY` | **是** | 无 | 32 字节加密主密钥（64 位十六进制或标准 Base64），用于加密 `accounts.enc.json` |
| `DATA_DIR` | 否 | `./data` | 加密账本和脱敏签到日志存放目录（Docker 版固定覆盖为 `/data`；代码也兼容 `XXZ_DATA_DIR`） |
| `ONEBOT_MODE` | 否 | `forward` | OneBot v11 模式：`forward`（连 NapCat）或 `reverse`（等 NapCat 来连） |
| `ONEBOT_WS_URL` | 否 | `ws://127.0.0.1:3001` | `ONEBOT_MODE=forward` 时要连接的 NapCat WS 地址（`ws://` 或 `wss://`） |
| `ONEBOT_LISTEN_HOST` | 否 | `127.0.0.1` | `ONEBOT_MODE=reverse` 时监听的地址（Docker 私有网络可填 `0.0.0.0`） |
| `ONEBOT_LISTEN_PORT` | 否 | `8081` | `ONEBOT_MODE=reverse` 时监听的端口（`1–65535`） |
| `ONEBOT_ACCESS_TOKEN` | 否 | 空 | 与 NapCat 约定的共享 `Bearer` 密钥，**强烈建议填写** |
| `COMMAND_PREFIX` | 否 | `/` | 指令前缀，例如改成 `!` 后命令变为 `!xxz` |
| `ADMIN_QQ_IDS` | 否 | 空 | 逗号分隔的管理员 QQ 号（如 `10001,10002`）。目前已在配置中预留校验，所有用户命令对每位 QQ 独立开放 |
| `ALLOWED_GROUP_IDS` | 否 | 空 | 逗号分隔的群白名单（如 `20001,20002`）；**留空表示响应所有群** |
| `CHECKIN_CRON_HOUR` | 否 | `8` | 每日自动签到的小时（`Asia/Shanghai`，`0–23`） |
| `CHECKIN_CRON_MINUTE` | 否 | `10` | 每日自动签到的分钟（`Asia/Shanghai`，`0–59`） |
| `CHECKIN_JITTER_SEC` | 否 | `300` | 多账号批量签到时，账号之间的最大随机等待秒数（`0–3600`） |
| `CHECKIN_NOTIFY_GROUPS` | 否 | 空 | 逗号分隔的群号；每日批量签到有结果时自动推送脱敏汇总到这些群；**留空时改为私聊（`send_private_msg`）将各自今日结果发给每位参与签到的用户** |
| `XXZ_BASE_URL` | 否 | `https://fxz.cmfj-ai.com` | 厦小智上游地址（必须为 `https://`，不允许内嵌账号密码） |
| `XXZ_TENANT_ID` | 否 | `10` | 默认企业租户 ID（`10` 为厦门大学） |
| `XXZ_NETWORK_PROFILE` | 否 | `school` | 请求头 `X-FXZ-Network-Profile` 标识 |
| `XXZ_MAC_MODE` | 否 | `auto` | MAC 签名路径模式：`auto`（遇到 `401` 按服务前缀自动切换尝试）、`full` 或 `stripped` |
| `XMU_SOCKS5_PROXY` | 否 | 空 | 可选 `socks5h://host:port`（不允许内嵌账密）；路由校园网主机——`*.xmu.edu.cn` / `xmu.edu.cn` 与厦小智上游 `fxz.cmfj-ai.com`——其余域名直连，代理不可达时直接失败 |
| `CAS_REAUTH_LEAD_SEC` | 否 | `600` | 提前多少秒用加密 CAS 凭据静默续期即将过期的账号（`0–86400`，默认 10 分钟） |
| `CAS_ALLOW_KICKOUT` | 否 | `true` | CAS 登录或续期（含提前与重试）遇到单点登录“踢掉旧会话”提示时是否自动确认（`false`/`0` 关闭） |
| `HEALTH_PORT` | 否 | `0` | 回环健康检查 `/health` 端口（`0` 关闭；仅监听 `127.0.0.1`；`Dockerfile` 与 `docker-compose.yml` 默认设 `8080`） |
| `REQUEST_TIMEOUT_MS` | 否 | `15000` | 上游 HTTP 请求超时毫秒数（`1000–120000`） |
| `LOG_LEVEL` | 否 | `info` | 日志级别：`info` 或 `debug` |

> 使用 `docker-compose.vpn.yml` 时，还可额外指定 `SECURELINK_IMAGE`（默认 `local/xmu-secure-link:latest`），并在 `.env.vpn` 中配置你的 `xmu_secure_link` 侧车参数。

---

## 8. 可选附加插件：本地反代 `plugins/local-proxy/`

如果你想在**自己的电脑**上，用 VS Code、Cursor、Python `openai` SDK 等工具直接调用厦小智，可以单独运行 `plugins/local-proxy/`。它和根目录的 Linux 机器人**完全无关**：
- `.dockerignore` 已把整个 `plugins/` 排除在外，`Dockerfile` 不会复制它，不会给 Linux 机器人增加任何依赖或暴露面。
- 本身也是零外部依赖（Node.js 20+ 纯 ESM），不用 `npm install`，进目录 `node src/index.mjs` 就能起。
- 默认监听 **`127.0.0.1:18540`**（专门避开官方桌面端占用的 `18530` 及 `18531–18533` 本地辅助进程），且默认拒绝绑定 `0.0.0.0` 等非回环地址。

支持 **Mode C 三种模式（`LOCAL_PROXY_MODE`）**：

| 模式 | 干什么用 | 是否需要开着 Windows 厦小智 |
| --- | --- | --- |
| `local`（默认） | 调用免费/活动算力 `aq-gateway-*` 模型（对接本机 `http://127.0.0.1:18530`） | **是** |
| `hangyan` | 透传你自己的航研个人付费包 `lingxi-hangyan-*`（直连 `https://ai.soho.komect.com/ai/llm/gw/v1`） | 否（Linux/macOS/Windows 都能跑） |
| `auto` | `lingxi-hangyan-*` 走 `hangyan`（未配 Key 返回 `503`），其余走 `local` | 仅调用 `local` 模型时需要 |

> **为什么 `local` 模式必须严格单用户？**  
> 因为官方 Windows 厦小智桌面端（`127.0.0.1:18530`）内部的 SQLite 数据库把 `local_api_key` 和 `last_login_user` 做成了全局单例，没有用户隔离列，**绝对不能**把它架在公网上给多人共用。

完整参数、PowerShell/Bash 启动命令和 Python SDK 示例，请直接看 [**`plugins/local-proxy/README.md`**](plugins/local-proxy/README.md)。

---

## 9. 安全与隐私说明

我们尽量把“会存什么、怎么存、发给谁”摊开说清楚：

- **本地加密**：`data/accounts.enc.json` 使用 `AES-256-GCM` 加密、每次写入随机 12 字节 IV、文件权限 `0600` 原子写入。
- **不存明文手机号**：短信登录/绑定时的手机号只在内存中暂存 5 分钟，完成或超时即删除；`crypto-store` 在写入时也会主动剥离 `phone`、`smsCode`、`password` 字段。
- **CAS TGC 严格同源隔离**：统一身份认证会话票据（CAS TGC）**只会**发给 `https://ids.xmu.edu.cn`，**绝不会**发给 `https://fxz.cmfj-ai.com`；反过来，`__Secure-fxz_enterprise_*` Cookie 也只发给 `fxz.cmfj-ai.com`。
- **不碰验证码/MFA**：遇到统一身份认证验证码或二次验证会直接停下，提示改用 `/xxz sso` 浏览器登录，绝不做自动打码或绕过。
- **日志与审计脱敏**：`data/checkin-audit.json` 只保留最近 30 天记录，且只存脱敏 QQ 号、状态和额度变化；日志和错误输出会统一经过脱敏器过滤手机号、密码、CAS TGC、`completion`、`MAC`、`Bearer`、`sk-*`、`eyJ*` 等内容。
- **给自建服主的提醒**：
  - 谁拿到 `XXZ_MASTER_KEY` 和 `accounts.enc.json`，谁就能解密里面保存的会话和（如果用户用了 `loginpwd` 的）CAS 凭据。请务必保护好 `.env`（`chmod 600`），不要提交到 Git，也不要把 `XXZ_MASTER_KEY` 和 `data/` 备份在同一个公开位置。
  - 如果你是给不太熟悉或彼此不完全信任的群友托管，**建议引导大家优先用 `/xxz sso` 浏览器登录**，不要存密码。
- **开源仓库自检**：提交改动前可运行 `npm run privacy-check`，它会扫描仓库里是否存在疑似密钥、JWT、私钥、手机号、非 RFC1918/非文档用途的公网 IPv4 字面量，也支持通过环境变量 `PRIVACY_DENYLIST` 或本地 `.privacy-denylist` 文件（已 gitignore）追加你自己的禁用词。

---

## 10. 当前实测状态与已知限制

当前实事求是的实测验证进度表：

| 模块 / 接口 | 当前状态 | 说明 |
| --- | --- | --- |
| `fxz.cmfj-ai.com` 认证接口（`/uni-interface-service/*`） | **已实测通过** | 登录、企业 SSO 创建与微信扫码等接口可公网直连访问 |
| `sms/send` 与 `login/check` RSA-PKCS1 加密 | **已实测通过** | 路径、字段与 1024-bit 公钥和官方 v1.6.17 桌面端一致 |
| 非移动号码短信受限码（`40109` / `104102`） | **已实测通过** | 已映射到友好提示并引导转微信扫码 |
| 企业 SSO（`tenantId=10`）完整认证链路 | **已实测通过** | 已实测会话创建、`CLOUD_HTTPS` 回调（无需开放本地 `18530` 或公网 webhook）、`ids.xmu.edu.cn` 常规金智登录页（含隐藏 `dynamicCode`）、OAuth 2.0 授权自动同意、`callback/xmu`、`/relay-resume` 与 `NEED_PHONE` |
| 微信扫码绑定（`/qr` `SCHOOL`/`xia`、`/status`、`POST /bind-qr`） | **已实测通过** | 上游虽标注 `image/png`，实际返回约 123 KB JPEG（已自动识别）；`POST /bind-qr` 成功返回全部 5 项凭据字段并已静态加密落盘 |
| `/fee-meter-service/*`（`config`、`eligibility`、`account/summary`、`token-accounts/getAccountInfo`、`gifts/receive`） | **✅ 已实测通过** | 已在允许访问的网络中端到端实测通过（`full` MAC 模式、`tenantId="0"`，成功查询余额并领取每日 `+500万`）；部分云服务器或非福建 IP 直连仍会返回上游静态 `403`，需部署在允许访问的节点或通过 `XMU_SOCKS5_PROXY` 走校园网（见 4.1/4.3）；协议与 MAC 签名已与官方 `1.6.17` 逐字节核对并通过全部单元测试 |
| 可选独立插件 `plugins/local-proxy/`（`127.0.0.1:18540`，`local`/`hangyan`/`auto`） | **单测通过（Mock 上游）；`local` 模式待本机 Windows v1.6.17 实机复核** | 零外部依赖，与核心 Linux Docker 镜像完全隔离 |

你可以随时用仓库内置的独立探针脚本 `scripts/smoke-step0.mjs`（`npm run smoke`）做安全自测——手机号、验证码和 `completion` 只接受环境变量，禁止传命令行参数：

```bash
# 1) 仅检查手机号状态（不发短信）
XXZ_PHONE=138xxxxxxxx npm run smoke -- --check-only

# 2) 短信登录并执行只读接口探测（加 --checkin 才会尝试签到）
XXZ_PHONE=138xxxxxxxx npm run smoke -- --send
XXZ_PHONE=138xxxxxxxx XXZ_CODE=123456 npm run smoke -- --verify

# 3) 交互式企业 SSO + 可选微信扫码绑定探针
npm run smoke -- --sso-start
npm run smoke -- --sso-step
# 如需传入回调链接里的 completion：
# XXZ_COMPLETION='http://127.0.0.1:18530/.../relay?completion=...' npm run smoke -- --sso-step
# 中途取消（会自动删除 scripts/xxz_sso_attempt.tmp 和 scripts/xxz_bind_qr.png）：
npm run smoke -- --sso-cancel
```

> **开发校验命令：**
> ```bash
> npm run check          # 对 src/、scripts/、test/ 下所有 .mjs 做语法检查
> npm test               # 运行全部单元测试（含 plugins/local-proxy/，零外网请求）
> npm run privacy-check  # 隐私与密钥扫描
> ```

---

## 11. 常见问题 FAQ

**Q1：电信/联通手机号收不到短信验证码，还报 `40109` 或 `104102`？**  
正常现象。厦小智官方短信接口只支持中国移动号。请改用 `/xxz loginpwd`（首次未绑定会自动发微信二维码）或 `/xxz sso` -> `/xxz sso qr`，用微信扫码绑定后再发 `/xxz sso bind`。

**Q2：点开 `/xxz sso` 给的链接，或者访问 `fxz.cmfj-ai.com` 一直打不开 / 报错？**  
最常见原因是本机代理/梯子把 `fxz.cmfj-ai.com` 绕到了境外节点。把它加入代理的**直连（DIRECT）**规则，或者切回手机流量再试。注意整个 OAuth 跳转必须在同一个浏览器窗口内完成。

**Q3：用 `/xxz loginpwd` 提示触发了验证码或二次验证怎么办？**  
本机器人不会绕过验证码，也不会保存这次失败的密码。直接改发 `/xxz sso` 在你自己的浏览器里完成一次登录即可。

**Q4：发完 `/xxz loginpwd` 忘了撤回消息，或者超过 2 分钟撤不回了怎么办？**  
机器人端不会把密码写进日志，但 QQ 聊天记录里会留下来。如果你担心 QQ 账号或设备安全，最稳妥的做法是去厦大统一身份认证页面改一次密码，然后重新 `/xxz loginpwd`（或直接发 `/xxz clearpwd` 改用 `/xxz sso`）。

**Q5：`XXZ_MASTER_KEY` 弄丢了怎么办？**  
`accounts.enc.json` 是标准 `AES-256-GCM` 加密，没有密钥无法恢复。重新生成一个新的 `XXZ_MASTER_KEY` 填进 `.env`，删掉旧的 `data/accounts.enc.json`，重启机器人后让大家重新登录一次即可（`checkin-audit.json` 不加密，可以保留）。

**Q6：在群里发 `/xxz checkin` 机器人完全没反应？**  
优先排查三件事：
1. `.env` 里的 `ALLOWED_GROUP_IDS` 是否填了值但漏掉了这个群号（留空才响应所有群）；
2. 命令前缀和大小写是否正确（默认 `/xxz checkin`，仅小写 ASCII）；
3. 调一下 `/health` 确认 `"onebotConnected": true`，并检查 NapCat 里的 `reportSelfMessage` / `messagePostFormat`（建议 `string`）与 `token` 是否一致。

**Q7：为什么 Linux 服务器不能直接跑免费的 `aq-gateway-*` 模型？**  
官方的免费平台模型是通过 Windows 桌面端（`厦小智-runner.exe`，x64 原生程序，监听 `127.0.0.1:18530`）提供并做本地鉴权的，没有 Linux 服务端版本。如果你想用免费模型，请在自己的 Windows 电脑上跑官方客户端配合 `plugins/local-proxy/`；如果你只买了个人的航研付费包，可以直接在私聊用 `/xxz hangyan` 拿直连凭证，或在任何系统上用 `LOCAL_PROXY_MODE=hangyan`。

**Q8：怎么备份、迁移或彻底卸载？**  
- **备份/迁移**：只需备份 `.env`（主要是 `XXZ_MASTER_KEY`）和 `data/` 目录（`accounts.enc.json`、`checkin-audit.json`）。迁到新机器时保持同一个 `XXZ_MASTER_KEY`，注意给 `data/` 设置 `chown 1000:1000`（Docker）或 `xxzbot:xxzbot`（systemd）。
- **卸载**：Docker 版执行 `docker compose down` 后删除项目目录和 `./data`；systemd 版执行 `sudo systemctl disable --now xiaxiaozhi-autosign-bot`，删除 `/etc/systemd/system/xiaxiaozhi-autosign-bot.service` 和 `/opt/xiaxiaozhi-autosign-bot` 即可。

**Q9：登录和微信扫码绑定都成功了，但发 `/xxz` 查余额或 `/xxz sign` 签到却报 `HTTP 403`？**  
这通常不是密码、MAC 签名或配置问题，而是上游 nginx 对 `/fee-meter-service/*` 启用了源 IP 访问限制（部分云服务器或非福建地区 IP 会收到静态 `403` 页面，而 `/uni-interface-service/*` 登录接口仍放行）。在部署机器上运行第 4.1 节的 `curl` 预检命令：若返回 `403`，可将机器人部署到允许访问的本地主机、校园网或福建地区节点；**更简单的办法是配置 `XMU_SOCKS5_PROXY`（或用 `docker-compose.vpn.yml`）走校园网——机器人会把 `fxz.cmfj-ai.com` 也送进 SOCKS5H 隧道**；返回 `401` 才说明网络连通正常。

**Q10：为什么第一天只领到了 `500万`（每日福利），`1000万` 新人福利还没到账？**  
官方 `1.6.17` 客户端规则明确限制：**“新人福利（1000 万）与每日福利（500 万）不能在同一天领取”**。如果当天已经领取了每日福利，未领取的新人福利可以等到**第二天**再领；只要 `canReceive` 为真，机器人会自动优先领取新人福利（`FIRST_LOGIN`）。

---

## 12. 致谢、开源协议与免责声明

- **开源协议**：本项目依据 **GNU Affero General Public License v3.0 only（`AGPL-3.0-only`）** 发布，完整条款见 [LICENSE](LICENSE)。
- **协议参考致谢**：厦小智接口路径、RSA-PKCS1 登录加密、HMAC-SHA256 MAC 签名及可选插件 `plugins/local-proxy/` 的 `/api/local/chat/{stream,block}` 与航研路由约定参考了 [Nana7mi0721/xiaxiaozhi](https://github.com/Nana7mi0721/xiaxiaozhi)（MIT 协议），详见 [NOTICE](NOTICE)。
- **校园 VPN 方案致谢**：可选校园网 SOCKS5H 侧车模板对接 [XMU-MoYu-Club/xmu_secure_link](https://github.com/XMU-MoYu-Club/xmu_secure_link)（GPL-3.0，基于 [XMU-MoYu-Club/MySecureLink](https://github.com/XMU-MoYu-Club/MySecureLink) 的 SecureLink 协议研究与实现），感谢两位上游项目的开源贡献。
- **QQ 协议接入致谢**：OneBot v11 WebSocket 适配基于 [NapNeko/NapCatQQ](https://github.com/NapNeko/NapCatQQ)。
- **免责声明**：本项目仅供个人学习、研究与自用，请遵守相关平台服务条款与校园管理规定。因不当配置（例如泄露 `XXZ_MASTER_KEY`、公开暴露 OneBot 反向 WS 端口或违规共享单用户本地代理）造成的任何损失或风险，由使用者自行承担。
