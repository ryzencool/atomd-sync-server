# 更新记录

## 0.1.0

第一个公开版本。

- 和官方 atomd Sync 同一份服务端代码，只存设备加密后的密文。
- 数据库用 SQLite（一个容器）或 PostgreSQL；文件存本机硬盘或任何兼容 S3 的对象存储。
- 一次性登录码登录：首次启动在日志里打印邀请码，`invite` 再发，已登录的设备可以给新设备生成登录码。
- 同一账号下的设备列表和退出登录；库的实时变动通知（WebSocket）。
- 镜像 `ghcr.io/ryzencool/atomd-sync-server`，支持 x86 和 ARM。
