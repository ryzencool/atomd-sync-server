# atomd 同步服务：Cloudflare Workers 版

不用自己的机器，把 atomd 同步服务部署到自己的 Cloudflare 账号上。它和上一级目录的 Rust 服务端说同一套协议：App 里选「自己的服务器」，填它的地址，用一次性登录码登录，和连 Rust 服务端一模一样，App 不用改。服务端只存密文——笔记内容、文件名和库名都在设备上加密。

- 账号、设备、登录、库、Head、配对等所有状态在**一个** Durable Object 里（SQLite 存储，免费套餐可用）。
- 库的加密文件存在 R2 存储桶里。设备拿 Durable Object 签发的短期地址（`/v1/blobs/…`，15 分钟有效），由 Worker 直接在设备和 R2 之间传，不经过 Durable Object。
- 实时变动提示走 WebSocket，连接挂在这个 Durable Object 上（休眠 API，空闲时不计时长）。
- 许可证同上一级：AGPL-3.0-only。

App 连它同步和连自己的服务器一样，需要 App 里的「自部署同步」（前 30 天免费试用，之后一次买断，或订阅官方云时附带），见[上一级的说明](../README.md#需要什么)。

## 一键部署

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/ryzencool/atomd-sync-server/tree/main/cloudflare)

点按钮后，Cloudflare 会把仓库复制到你的 GitHub 账号、建好 Durable Object 和 R2 存储桶并部署。设置页上可以改 Worker 名（默认 `atomd-sync`）、存储桶名（默认 `atomd-sync-files`）、`ATOMD_QUOTA`（每个新账号能存的字节数，空着不限）和 `ATOMD_GRANT_SECONDS`（上传、下载地址多久有效，空着 900 秒）。账号还没开通 R2 的，先在控制台里开通（Cloudflare 可能要求绑定付款方式，免费额度内不扣费）。

也可以手动部署：

```sh
git clone --depth 1 https://github.com/ryzencool/atomd-sync-server.git
cd atomd-sync-server/cloudflare
npm ci
npx wrangler login
npx wrangler r2 bucket create atomd-sync-files
npx wrangler deploy
```

## 第一个登录码

服务第一次收到请求、还没有账号时，生成一个 7 天有效的登录码，打印在 Workers 日志里：

1. 在浏览器打开 `https://<你的地址>/v1/info`（或者直接在 App 里填地址，App 登录前也会访问它）。
2. Cloudflare 控制台 › Workers 和 Pages › `atomd-sync` › 日志（Logs），找这一条：

   ```
   No account yet. In atomd, Settings › Sync › Your own server, sign in with

       XXXX-XXXX-XXXX-XXXX

   It makes the first account and works once, for 7 days.
   ```

3. 在 atomd 里：设置 › 同步 › 自己的服务器，填地址和这个码。它建第一个账号，只能用一次。

码只在日志里出现，不会通过任何接口返回。没看到的话，过一两分钟再打开一次 `/v1/info`：服务每次启动都会把同一个码再打印一遍，直到它被用掉；过期了就换一个新的。其他设备登录用 App 里「同步 › 在另一台设备登录」生成的码（10 分钟有效）。

## 绑定自己的域名

**`*.workers.dev` 在中国大陆基本访问不了**，在国内用请一定绑定自己的域名（域名要托管在 Cloudflare）：控制台 › Workers 和 Pages › `atomd-sync` › 设置 › 域和路由 › 添加 › 自定义域，填比如 `sync.example.com`。证书由 Cloudflare 自动签发，App 里填 `https://sync.example.com`。即便绑了域名，国内访问 Cloudflare 的速度也看线路，不保证稳定。

## 免费套餐的限额

个人用一般够；超出时当天的请求会失败（App 显示同步暂时不可用，过后自动重试），UTC 零点重置。

| 项目 | 免费额度 |
| --- | --- |
| Workers 请求 | 每天 10 万次；每次最多 10 ms CPU，请求体最大 100 MB（本服务单个文件最大 8 MiB） |
| Durable Object 请求 | 每天 10 万次（每个 HTTP 请求、每次 WebSocket 连接各算一次） |
| Durable Object 时长 | 每天 13,000 GB-s |
| SQLite 读写 | 每天读 500 万行、写 10 万行；存储共 5 GB |
| R2 | 存储 10 GB·月；写类操作每月 100 万次，读类每月 1000 万次；出站流量免费 |

最容易碰到的是**每天写 10 万行**：第一次上传一个很大的库（上万个文件）时，每个文件要写几行，可能当天传不完，第二天接着传。每个文件的上传和下载各算一次 Workers 请求；准备、完成和换下载地址一批最多 512 个文件才算一次 Durable Object 请求。具体数字以 Cloudflare 的价格页为准。

## 和 Rust 服务端的区别

接口、状态码和 JSON 一致，同一套契约测试在两边都通过（见下面「开发」）。不同的地方：

- **没有推送**：`/v1/info` 的 `push` 为空，`PUT /v1/push` 回 404（和 Rust 服务端不设 Apple 推送密钥时一样）。App 在后台时收不到变动，打开时照常同步。
- **心跳由 App 发起**：Workers 不能主动发 WebSocket Ping，改由 App 每 25 秒发一次，Cloudflare 自动回 Pong，Durable Object 休眠时也一样，不额外计费。需要 App 新版本；旧版 App 大约每分钟重连一次，不影响同步结果。
- **只有一个 Durable Object**：所有请求排队经过它。个人用足够，不适合很多人共用。
- **没有 `invite` 命令**：只有第一个登录码能建账号，一般就是一个账号；其他设备用 App 生成的码登录到这个账号。
- 第一个登录码在建账号前以明文存在 Durable Object 里（这样每次启动都能再打印同一个码），建好账号就删掉。Rust 服务端只存码的摘要、每次启动打印一个新码。
- 没有 PostgreSQL / S3 / 对账报表这些选项；数据在 Durable Object 和 R2 里，没有现成的导出工具。要换到 Rust 服务端，在 App 里换同步方式，让设备把库重新传上去。
- 访问令牌到期时，它的 WebSocket 由 Durable Object 的定时器（alarm）准时关闭；Rust 服务端是每 30 秒复查一次。

## 开发

```sh
npm ci
npm run check        # TypeScript 类型检查
npm test             # 契约测试：本机 wrangler dev（不需要 Cloudflare 账号）
npm run test:rust    # 同一套测试跑 Rust 服务端（先 cargo build，SQLite 放临时目录）
npm run dev          # 本机起一个，数据在 .wrangler/
```

契约测试（`test/contract.test.ts`）只走 HTTP 和 WebSocket：登录码、续期、退出、设备列表和撤销、库和记录、Head、文件直传（准备、上传、完成、下载，地址过期、不能覆盖、预占回收，上传下载地址不带登录凭证）和列表、额度、只读钥匙（拿它试遍所有接口）、配对、事件推送和会话结束时断开、推送 404、各种错误码。测试把地址有效期设成 4 秒（`ATOMD_GRANT_SECONDS`），好看到它过期。测试用的 Worker 入口 `test/entry.ts` 多一个 `POST /__test/invite`（相当于 Rust 的 `invite`），部署的 Worker 没有它。

用真实的 Rust 客户端测（在 atomd 主仓库里，`Server::local` 连 `127.0.0.1:<端口>`，`ATOMD_TEST_PORT` 不设时是 8787）：

```sh
npx wrangler dev --port 18788 --persist-to /tmp/atomd-cf   # 日志里有第一个登录码
# 用第一个码登录得到 Mac 的 accessToken，再用它 POST /v1/session/codes 给 Phone 登录
ATOMD_TEST_PORT=18788 ATOMD_TEST_MAC=<Mac accessToken> ATOMD_TEST_PHONE=<Phone accessToken> \
  cargo test -p atomd-sync-remote --test server_live -- --ignored
```

代码：`src/index.ts`（Worker：`/healthz`，`/v1/blobs/…` 上的文件在设备和 R2 之间的传输），`src/server.ts`（Durable Object：其余所有接口、签发地址、额度记账、过期预占回收、WebSocket），`src/schema.ts`（表结构，照搬 Rust 服务端的 SQLite 迁移；另有一张表存签地址的密钥）。
