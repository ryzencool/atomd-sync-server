# 更新记录

## 未发布

- 后台唤醒：设了 Apple 推送密钥（`ATOMD_APNS_*`）时，库有变动就给其他 iPhone/iPad 发静默推送，App 在后台同步。新接口 `PUT/DELETE /v1/push`，`/v1/info` 多了 `push`。数据库多一张 `push_tokens` 表（启动时自动迁移）。

## 0.1.0

第一个公开版本。

- 和官方 atomd Sync 同一份服务端代码，只存设备加密后的密文。
- 数据库用 SQLite（一个容器）或 PostgreSQL；文件存本机硬盘或任何兼容 S3 的对象存储。
- 一次性登录码登录：首次启动在日志里打印邀请码，`invite` 再发，已登录的设备可以给新设备生成登录码。
- 同一账号下的设备列表和退出登录；库的实时变动通知（WebSocket）。
- 镜像 `ghcr.io/ryzencool/atomd-sync-server`，支持 x86 和 ARM。
