# 更新记录

每个版本分两部分：**自部署**是自己部署的人要看的；**官方服务**是只在官方 atomd Sync 里开启的功能（见 [docs/OFFICIAL.md](docs/OFFICIAL.md)），自部署不设相关变量就不受影响。

## 0.5.0

2026-12-27。

**自部署**

- 可以把一台设备从库里移除：在 App 的 **设置 › 同步 › 设备** 里点「移除」，那台设备就停止同步这个库，已在它上面的文件不受影响，也不会被退出登录。需要 1.17.0 之后的 App；服务器还是旧版本时，App 会提示先更新。
- 更新时数据库在启动时自动迁移（多一张 `vault_removed_devices` 表），不用动手。Cloudflare 版同样支持。
- 更新后不能直接换回 0.4.0，它会拒绝启动。一定要换回去时，先停下服务、备份数据库，按所用的数据库执行一行，再启动 0.4.0；只会丢掉移除记录：
  - SQLite：`DROP TABLE vault_removed_devices; DELETE FROM schema_migrations WHERE version = 6;`
  - PostgreSQL：`DROP TABLE vault_removed_devices; DELETE FROM schema_migrations WHERE version = 11;`
- 接口：新增 `PUT /v1/vaults/{v}/devices/{syncDeviceId}/removed`，`GET /v1/vaults/{v}/state` 多返回 `removed`，见 `protocol-v1.md`。

**官方服务**

- 已登录的设备也能调 `POST /v1/session/codes` 为另一台设备生成登录码（原来只有自部署可以）：App 里扫一下二维码就能加入，新设备不用再登录 Dino ID。码 10 分钟有效、用一次就失效。

## 0.4.0

0.1.0 之后第一个发布的镜像，包含 0.2.0、0.3.0 的改动。

**自部署**

- **接口和 0.1.0 不兼容**：文件改成设备直接传到存储（0.2.0）。现在的 atomd App 按这个版本工作，连不上 0.1.0 的服务器。从 0.1.0 升级时数据库自动迁移，已存的文件不用动。
- 文件可以存到任何兼容 S3 的对象存储，设备直接上传下载，文件不经过服务器；新变量 `ATOMD_S3_PUBLIC_ENDPOINT`、`ATOMD_S3_NO_OVERWRITE`、`ATOMD_GRANT_SECONDS`，见 [SELF-HOSTING.md](SELF-HOSTING.md#用对象存储存文件)。
- 存储桶开了版本控制时，下载锁定上传时的版本，覆盖不了已存的文件。
- 传了一半的文件和过期的预占自动回收。
- 新增 Cloudflare Workers 版（[cloudflare/](cloudflare/README.md)），不用自己的机器。
- 0.3.0、0.4.0 本身只改了官方服务的部分（数据库多几张表和列，启动时自动迁移），自部署的行为不变。

**官方服务**

- 开启收费时存储只来自 Dino ID：去掉这个模式下的 `ATOMD_NEW_ACCOUNT_QUOTA`（再设就拒绝启动，要先从配置里删掉）。不开收费的 Dino ID 登录（本机开发）照旧用它。
- 第一次见到账号时问 Dino ID：登录时如果还没有这个账号的权益快照，就查 `/api/products/{产品}/entitlements/{sub}`（用收费的机密客户端），Dino ID 先发免费额度再回完整快照；最多等 5 秒，问不到时账号先只读，后台每分钟再问。开收费前就有的账号也会问一次。
- 权益分段（`periods`）：额度取此刻所在那一段的 `storageBytes`，到点自动换下一段（例如付费 50 GB 到期后回到免费 200 MB），后台每分钟检查一次，不等新的推送。
- 数据库：`billing_snapshots.seq` 允许 0（问过但还没有变动），`storage_accounts` 多一列 `quota_changes_at`（启动时自动迁移）。

## 0.3.0（没有单独发布，随 0.4.0）

**自部署**：没有变化。

**官方服务**

- 按 Dino ID 的权益定额度（官方服务用，自部署不设就不变）：新变量 `ATOMD_DINO_PRODUCT`、`ATOMD_DINO_BILLING_HOOK_SECRET`、`ATOMD_DINO_BILLING_CLIENT`、`ATOMD_DINO_BILLING_CLIENT_SECRET`，可选 `ATOMD_DINO_SYNC_ENTITLEMENT`（默认 `sync`）、`ATOMD_BILLING_GRACE_DAYS`（默认 7）。只设一部分时拒绝启动。
- 新接口 `POST /v1/billing/hook` 接收 Dino ID 签名的权益快照（只在开启时存在）；后台每 10 分钟拉一次对账接口补上漏掉的推送。
- 有同步权益时额度取 `storageBytes`，到期后再宽限几天可写；没有时立即只读，数据保留，照常能读和下载。先付款后登录的，第一次登录时生效。
- 数据库多两张表 `billing_snapshots`、`billing_feed`（启动时自动迁移）。

## 0.2.0（没有单独发布，随 0.4.0）

**不兼容 0.1.0 的客户端接口**：文件不再经过服务转发。需要搭配支持「直传」的 atomd App；之前发布的 App 都还没有「自己的服务器」，不受影响。从 0.1.0 升级时数据库自动迁移，已存的文件不用动。

- 文件直传：设备先 `POST …/objects/prepare` 拿到短期上传地址，直接把文件传到存储，再 `POST …/objects/complete`；下载用 `POST …/objects/download` 换地址。一次最多 512 个文件。旧的 `PUT/GET …/objects/{key}` 去掉了。存 S3 时地址是预签名 URL，文件的字节不经过本服务；存本机硬盘时地址指回本服务的 `/v1/blobs/…`。
- 新变量：`ATOMD_S3_PUBLIC_ENDPOINT`（设备连存储桶的地址，例如阿里云 OSS 服务器走内网、设备走外网）、`ATOMD_S3_NO_OVERWRITE`（防覆盖方式，阿里云 OSS 自动识别）、`ATOMD_GRANT_SECONDS`（地址有效期，默认 15 分钟）。阿里云 OSS 的区域从地址自动识别。
- 存储桶开了版本控制时，上传确认会记下文件的版本号，之后的下载地址都锁定这个版本：即使文件被覆盖，设备下载到的仍是原来的内容。数据库多一列 `storage_objects.version_id`，启动时自动迁移。建议开版本控制，并让旧版本保留 30 天，见 SELF-HOSTING.md。
- 后台回收：过期的预占按时释放，传了但没完成的文件自动删掉（以前要等同一账号下次上传才回收）。
- Cloudflare Workers 版（`cloudflare/`）：同一套协议跑在 Durable Object + R2 上，一键部署到自己的 Cloudflare 账号，第一个登录码在 Workers 日志里。没有推送和 `invite`。同一套契约测试跑两边。

**官方服务**

- 后台唤醒：设了 Apple 推送密钥（`ATOMD_APNS_*`）时，库有变动就给其他 iPhone/iPad 发静默推送，App 在后台同步。新接口 `PUT/DELETE /v1/push`，`/v1/info` 多了 `push`。数据库多一张 `push_tokens` 表（启动时自动迁移）。

## 0.1.0

第一个公开版本。

- 和官方 atomd Sync 同一份服务端代码，只存设备加密后的密文。
- 数据库用 SQLite（一个容器）或 PostgreSQL；文件存本机硬盘或任何兼容 S3 的对象存储。
- 一次性登录码登录：首次启动在日志里打印邀请码，`invite` 再发，已登录的设备可以给新设备生成登录码。
- 同一账号下的设备列表和退出登录；库的实时变动通知（WebSocket）。
- 镜像 `ghcr.io/ryzencool/atomd-sync-server`，支持 x86 和 ARM。
