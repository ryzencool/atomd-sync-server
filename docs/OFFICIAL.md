# 官方服务专用的部分

官方的 atomd Sync 和自部署跑的是同一份代码。下面这些只在官方服务里开启：要 Dino ID（atomd 的账号服务）或 atomd 开发者的 Apple 推送密钥。**自己部署时不用设这些变量，也不用读这一篇**；不设时它们都是关闭的，接口也不存在。

## Dino ID 登录

**Dino ID（`ATOMD_SIGN_IN=dino`，官方服务）**：`ATOMD_DINO_ISSUER` 为签发方地址，`ATOMD_DINO_CLIENT` 默认 `atomd-app`，`ATOMD_PUBLIC_URL` 是本服务的资源地址（访问令牌的 `aud`，默认 `http://127.0.0.1:8787`）。不开收费时（本机开发），`ATOMD_NEW_ACCOUNT_QUOTA` 为每个新账号的字节数（空着则新账号没有自己的存储）；开了收费，存储只来自 Dino ID 的权益，再设它就拒绝启动。兑换时 `Authorization` 带 Dino ID 为本服务签发的 RS256 访问令牌；服务端经发现文档取公钥（未知 `kid` 最多每分钟重取一次），核对签名、`iss`、`aud`、`client_id` 和有效期，再按 `(iss, sub)` 找到或新建账号。邮箱、手机号不会传到本服务。

## 按权益定额度（Dino ID 收费）

只在 `ATOMD_SIGN_IN=dino` 时可用。下面四个必填变量都设了才开启；一个都不设就是关闭，和以前完全一样；只设了一部分时拒绝启动，并列出缺哪些。设了这些变量但登录方式不是 `dino` 也拒绝启动。日志里不出现密钥、请求正文和账号的 `sub`。

| 变量 | 说明 |
| --- | --- |
| `ATOMD_DINO_PRODUCT` | 本服务在 Dino ID 里的产品 ID，例如 `atomd`（必填） |
| `ATOMD_DINO_BILLING_HOOK_SECRET` | 推送签名密钥：Dino ID `hooks set` 时只显示一次的那个（必填） |
| `ATOMD_DINO_BILLING_CLIENT`、`ATOMD_DINO_BILLING_CLIENT_SECRET` | 属于这个产品的机密客户端，用来拉对账接口、问新账号的权益（必填） |
| `ATOMD_DINO_SYNC_ENTITLEMENT` | 同步存储对应的权益，默认 `sync` |
| `ATOMD_BILLING_GRACE_DAYS` | 权益到期后还能写入的天数（0 至 365），默认 7 |

**推送地址**：`POST /v1/billing/hook`（在 Dino ID 里 `hooks set` 登记为 `<ATOMD_PUBLIC_URL>/v1/billing/hook`）。不要设备会话，凭签名认人：先按 `X-Dino-Signature: t=<秒>, v1=<十六进制 HMAC-SHA256(密钥, t + "." + 原始正文)>` 常量时间核对签名，`t` 和本机时钟差超过 300 秒也拒绝，签名不对返回 401，核对后才解析 JSON。正文最大 64 KiB（超出 413）；`iss` 必须等于 `ATOMD_DINO_ISSUER`，否则 400；读不懂的变动 400（Dino ID 会重试 24 小时）；别的产品的变动 204 并跳过。写入提交后才回 204。同一进程最多同时处理 4 个推送，其余排队。签名错误的请求每分钟最多记一行日志。关闭时这个地址不存在（404）。

**对账**：启动时、之后每 10 分钟左右（前后随机一分钟），从记下的位置拉 `{ATOMD_DINO_ISSUER 的源}/api/products/{产品}/entitlement-changes?after=<位置>&limit=200`（HTTP Basic 用上面的客户端），`more` 为真就接着拉。每页的变动和新位置在同一个事务里提交，位置存在 `billing_feed` 表；多个实例同时拉时锁住这一行，后到的从新位置接着拉。出错后等 30 秒起逐次加倍（最长 10 分钟）再试，429 按 `Retry-After` 等。签发方不是本机时必须是 https；请求有连接 10 秒、整体 30 秒的超时，不跟随重定向。

**第一次见到账号**：开了收费，存储只来自 Dino ID，本服务不给新账号默认额度。账号登录时（Dino ID 令牌核对之后、建账号之前），如果 `billing_snapshots` 里还没有它，就问 Dino ID：`GET {ATOMD_DINO_ISSUER 的源}/api/products/{产品}/entitlements/{sub}`（HTTP Basic 用上面的客户端）。Dino ID 把这次查询算作「第一次使用」，先发自动发放的商品（免费额度），再返回和推送一样的完整快照 `{seq, iss, sub, product, entitlements}`，本服务按下面同样的规则存下并应用；`seq` 为 0（还没有任何变动）也存，表示问过了，以后不再问。404 `{"error":"unknown_subject"}` 当作没有任何权益（存一条 `seq` 0 的空快照）；别的 404、5xx、超时都不算回答。

- 登录最多等 5 秒；问不到时照常登录，但账号没有自己的存储，只读（能读别人共享给它的库，不能建库）。
- 后台每分钟找出还没问过的账号（每次最多 100 个，按建号时间）再问一遍，出错后等 30 秒起逐次加倍（最长 10 分钟）。开收费前就有的账号也这样问一次，之后按 Dino ID 的权益定额度。
- 回答的 `iss`、`product`、`sub` 必须和问的一致，否则不用。

**快照怎么用**：每条变动是这个账号在本产品里当前所有权益的完整快照，按 `(iss, sub)` 记在 `billing_snapshots`，只有 `seq` 比记下的新才生效，所以重复、乱序的推送和对账拉到的同一条都不会改两次（旧的、重复的也回 204）。

- 有同步权益：额度取「此刻落在哪一段」的 `periods[].params.storageBytes`（`periods` 从当前段起点开始、按时间排好、首尾相接；此刻早于第一段时用第一段，过了最后一段、在宽限期里时用最后一段）；没有 `periods` 的快照当作一段，取 `params.storageBytes`。必须是非负整数；缺了或不对时记日志、额度不变，只改到期时间。`writable_until` = 权益的 `until` + 宽限天数；`until` 为空表示永久，`writable_until` 为空。
- 段落切换：应用快照时把下一段的起点记在 `storage_accounts.quota_changes_at`。后台每分钟把到点的账号（每次最多 100 个）按存着的快照重新应用一次，额度换成新一段的，`quota_changes_at` 移到再下一段或清空。所以「50 GB 到 2027-12-23，之后 200 MB」到点后一分钟内变成 200 MB，不用等 Dino ID 再推送。用了超过新额度的账号数据保留、照常能读，只是传不了新文件（507）。
- 没有同步权益（退款、收回）：立即只读，`writable_until` 设为现在（已经只读的保持原来的时间）。数据和额度都保留。只读时仍可登录、列库、读 Head、列文件、下载；新建库、上传、发布 Head、登记设备返回 403。`GET /v1/storage` 的 `writableUntilMs` 和 `expired` 反映这个时间。
- 账号还不存在（先付款、后第一次登录同步）：快照先存着，第一次登录建账号时在同一个事务里应用。PostgreSQL 上同一 `(iss, sub)` 的变动和建账号用咨询锁排队，两边不会错过彼此。

免费额度、试用都是 Dino ID 里的商品（自动发放、免费领取），本服务只看权益；改免费额度在 Dino ID 后台改，不用改这里的设置。

## 后台唤醒（Apple 推送）

App 被系统挂起或没在运行时，WebSocket 收不到变动。设了 `ATOMD_APNS_KEY`（Apple 开发者后台建的 `.p8` 推送密钥的路径）和 `ATOMD_APNS_KEY_ID`、`ATOMD_APNS_TEAM_ID`、`ATOMD_APNS_TOPIC`（App 的 Bundle ID）时，库有变动就通过 Apple 推送服务给其他 iPhone/iPad 发静默推送，App 在后台被唤醒，同步一轮。推送只能发给密钥所属开发者的 App，所以只有官方服务能唤醒官方 App；自己部署的服务器不设这些，设备打开 App 时照常同步。

- `PUT /v1/push`，正文 `{"service":"apns","token":"<十六进制设备令牌>","environment":"production"|"sandbox"}`，登记本安装实例的令牌，204；同一令牌原先属于别的安装实例（重装、重新登录）时先删掉那条。没开推送的服务器回 404。`DELETE /v1/push` 取消。退出登录和撤销设备时一并删掉。
- 推送只带变动的库 ID（服务端的 UUID），不带内容和文件名：`{"aps":{"content-available":1},"vaults":["…"]}`，`apns-push-type: background`，优先级 5，一小时后过期。
- 变动后等 2 秒合并后面的变动，同一设备至少隔 60 秒推一次（Apple 每小时只给 App 少量后台唤醒），发起变动的安装实例不推。
- Apple 回 410 或 `BadDeviceToken` 时删掉该令牌；提供方令牌（ES256 JWT）每 40 分钟换一次，过期时重签重试一次。
- 推送在进程内排队，不落库：进程重启时还没发出的推送丢掉，设备下次打开时照常同步。

## 本机开发

维护者在 atomd 主仓库里用 `scripts/official-sync-dev.sh` 起一整套（Dino ID、本服务和 App），本仓库里没有这个脚本。
