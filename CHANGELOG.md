# 更新记录

## 0.2.0

**不兼容 0.1.0 的客户端接口**：文件不再经过服务转发。需要搭配支持「直传」的 atomd App；之前发布的 App 都还没有「自己的服务器」，不受影响。从 0.1.0 升级时数据库自动迁移，已存的文件不用动。

- 文件直传：设备先 `POST …/objects/prepare` 拿到短期上传地址，直接把文件传到存储，再 `POST …/objects/complete`；下载用 `POST …/objects/download` 换地址。一次最多 512 个文件。旧的 `PUT/GET …/objects/{key}` 去掉了。存 S3 时地址是预签名 URL，文件的字节不经过本服务；存本机硬盘时地址指回本服务的 `/v1/blobs/…`。
- 新变量：`ATOMD_S3_PUBLIC_ENDPOINT`（设备连存储桶的地址，例如阿里云 OSS 服务器走内网、设备走外网）、`ATOMD_S3_NO_OVERWRITE`（防覆盖方式，阿里云 OSS 自动识别）、`ATOMD_GRANT_SECONDS`（地址有效期，默认 15 分钟）。阿里云 OSS 的区域从地址自动识别。
- 存储桶开了版本控制时，上传确认会记下文件的版本号，之后的下载地址都锁定这个版本：即使文件被覆盖，设备下载到的仍是原来的内容。数据库多一列 `storage_objects.version_id`，启动时自动迁移。建议开版本控制，并让旧版本保留 30 天，见 SELF-HOSTING.md。
- 后台回收：过期的预占按时释放，传了但没完成的文件自动删掉（以前要等同一账号下次上传才回收）。
- Cloudflare Workers 版（`cloudflare/`）：同一套协议跑在 Durable Object + R2 上，一键部署到自己的 Cloudflare 账号，第一个登录码在 Workers 日志里。没有推送和 `invite`。同一套契约测试跑两边。
- 后台唤醒：设了 Apple 推送密钥（`ATOMD_APNS_*`）时，库有变动就给其他 iPhone/iPad 发静默推送，App 在后台同步。新接口 `PUT/DELETE /v1/push`，`/v1/info` 多了 `push`。数据库多一张 `push_tokens` 表（启动时自动迁移）。

## 0.1.0

第一个公开版本。

- 和官方 atomd Sync 同一份服务端代码，只存设备加密后的密文。
- 数据库用 SQLite（一个容器）或 PostgreSQL；文件存本机硬盘或任何兼容 S3 的对象存储。
- 一次性登录码登录：首次启动在日志里打印邀请码，`invite` 再发，已登录的设备可以给新设备生成登录码。
- 同一账号下的设备列表和退出登录；库的实时变动通知（WebSocket）。
- 镜像 `ghcr.io/ryzencool/atomd-sync-server`，支持 x86 和 ARM。
