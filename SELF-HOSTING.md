# 自己部署 atomd 同步服务

把笔记库同步到你自己的服务器上。和官方的 atomd Sync 是同一份服务端代码，同样端到端加密：笔记、文件名、库名都在设备上加密后才上传，服务器和它的管理员都读不到内容。

## 需要什么

- 一台装了 Docker（带 Compose）的机器：家里的 NAS、小主机，或一台云服务器。1 核、512 MB 内存够用。文件默认存在这台机器的硬盘上，按笔记和附件的大小准备；也可以存到 S3 等对象存储（见「用对象存储存文件」）。
- 设备要能访问到它：
  - **只在家里或通过 Tailscale 用**：直接用 `http://` 就行，例如 `http://192.168.1.20:8787`、`http://nas.local:8787`、`http://100.x.y.z:8787`。
  - **从公网访问**：必须是 `https://`。App 会拒绝公网上的 `http://` 地址，因为登录凭证会经过它。见下面的「HTTPS」。
- App 里的「自部署同步」：atomd 连自己的服务器同步需要它。前 30 天免费试用，之后在 App 的 **设置 › 同步 › 方案** 里一次买断；订阅任意一档官方云也包含它。到期只暂停同步，设备上的文件不受影响。服务端本身免费。

## 部署

下载部署文件（只用到其中的 `deploy` 文件夹，服务本身是现成的镜像 `ghcr.io/ryzencool/atomd-sync-server`，支持 x86 和 ARM）：

```sh
git clone --depth 1 https://github.com/ryzencool/atomd-sync-server.git
cd atomd-sync-server/deploy
```

没有 git 的话，在 GitHub 页面上 **Code › Download ZIP**，解压后进入 `deploy` 文件夹。然后选一种数据库。

**SQLite（个人和家庭用，推荐）**：只有一个容器，数据库是 `files` 数据卷里的一个文件。

```sh
cp .env.example .env
echo COMPOSE_FILE=compose.sqlite.yaml >> .env
docker compose up -d
```

**PostgreSQL**：两个容器，同步服务 `sync` 和它自己的 PostgreSQL `db`，数据分别在 `files`、`db` 两个数据卷里。用户很多，或者你习惯用 PostgreSQL 运维时选它。

```sh
cp .env.example .env
# 编辑 .env：POSTGRES_PASSWORD 填一个长随机串，比如 openssl rand -hex 24 的输出
docker compose up -d
```

服务启动时自动建表，以后升级也自动迁移。两种数据库之间不能直接搬数据，选定后就一直用它。下面的命令两种都一样（SQLite 靠 `.env` 里的 `COMPOSE_FILE` 找到它的配置）。

第一次启动时还没有账号，服务会在日志里打印一个邀请码：

```sh
docker compose logs sync
```

```
No account yet. In atomd, Settings › Sync › Your own server, sign in with

    ABCD-EFGH-JKMN-PQRS

It makes the first account and works once, for 7 days.
```

## 在 App 里连接

1. 打开 **设置 › 同步**，存储选 **自己的服务器**。
2. 填服务器地址（如 `http://192.168.1.20:8787` 或 `https://sync.example.com`）和上面的登录码，点 **连接**。
3. 新建一个同步库，App 会给你一个**恢复密钥**，请存好。它是解开笔记的唯一钥匙，服务器上没有。

**加第二台设备**：在已连上的设备上打开 **设置 › 同步**，点 **在另一台设备登录 › 生成登录码**，10 分钟内在新设备上填这个码（地址相同），就登录到同一个账号，然后选择要加入的库。

**给别人开账号**（每个邀请码建一个独立账号，彼此看不到对方的库）：

```sh
docker compose exec sync atomd-sync-server invite            # 7 天有效
docker compose exec sync atomd-sync-server invite --days 1
```

## 配置（`.env`）

| 变量 | 说明 |
| --- | --- |
| `COMPOSE_FILE` | 用 SQLite 时填 `compose.sqlite.yaml`；用 PostgreSQL 时不填 |
| `ATOMD_VERSION` | 用哪个版本的服务，默认 `latest`（最新）；想停在某个版本就填它，如 `0.4` |
| `POSTGRES_PASSWORD` | PostgreSQL 的密码，用它时必填 |
| `ATOMD_BIND` | 监听哪个网卡，默认 `0.0.0.0`；前面有反向代理时改成 `127.0.0.1` |
| `ATOMD_PORT` | 对外端口，默认 `8787` |
| `ATOMD_QUOTA` | 每个新账号最多存多少字节；空着不限 |
| `ATOMD_GRANT_SECONDS` | 设备上传、下载文件的地址多久有效（秒）；空着是 900（15 分钟） |

改完执行 `docker compose up -d` 生效。

## 用对象存储存文件

文件默认存在 `files` 数据卷里。也可以存到任何兼容 S3 的对象存储：AWS S3、Cloudflare R2、阿里云 OSS、腾讯云 COS、Backblaze B2，或自建的 SeaweedFS、Garage、MinIO 等。数据库仍然在本机。

设备上传和下载文件时**直接连存储桶**：服务只给设备签发一个短期地址（预签名 URL），文件的字节不经过这台服务器。所以存储桶要能被设备访问到，服务器的带宽也不会被文件占用。

先在对象存储里建一个存储桶，再建一个只能读写这个桶的密钥，然后在 `.env` 里填：

| 变量 | 说明 |
| --- | --- |
| `ATOMD_S3_ENDPOINT` | 服务器连存储桶用的地址，例如 `https://s3.us-east-1.amazonaws.com`、`https://账户ID.r2.cloudflarestorage.com`、`https://oss-cn-heyuan-internal.aliyuncs.com` |
| `ATOMD_S3_PUBLIC_ENDPOINT` | 设备连存储桶用的地址；空着就和上面一样。服务器走内网地址、容器名或 IP 时必须填设备能访问的地址。须是 https（服务本身用 http 时也可以是 http） |
| `ATOMD_S3_BUCKET` | 存储桶名 |
| `ATOMD_S3_ACCESS_KEY` / `ATOMD_S3_SECRET_KEY` | 密钥 |
| `ATOMD_S3_REGION` | 区域；AWS 和阿里云 OSS 的地址会自动识别，R2 填 `auto`，其他服务按它的 S3 兼容文档填写（空着默认 `us-east-1`） |
| `ATOMD_S3_PREFIX` | 桶里的文件夹，例如 `atomd`；空着就放在桶的根目录 |
| `ATOMD_S3_PATH_STYLE` | 填 `true` 时用 `地址/桶名/文件` 的形式（多数自建服务需要）；IP 地址或容器名这类地址会自动这样用 |
| `ATOMD_S3_NO_OVERWRITE` | 怎样要求存储桶不覆盖已有文件：`if-none-match`（AWS S3、R2、MinIO）、`oss`（阿里云 OSS）或 `off`（都不支持的存储）。空着时 `aliyuncs.com` 的地址用 `oss`，其他用 `if-none-match` |

**例子：阿里云 OSS（河源）**，同步服务跑在同地域的阿里云服务器上。服务器走内网（不花外网流量），设备走外网：

```sh
ATOMD_S3_ENDPOINT=https://oss-cn-heyuan-internal.aliyuncs.com
ATOMD_S3_PUBLIC_ENDPOINT=https://oss-cn-heyuan.aliyuncs.com
ATOMD_S3_BUCKET=你的桶名
ATOMD_S3_ACCESS_KEY=…
ATOMD_S3_SECRET_KEY=…
ATOMD_S3_PREFIX=atomd
```

区域自动识别为 `oss-cn-heyuan`（不对时用 `ATOMD_S3_REGION` 改），防覆盖自动用 OSS 的 `x-oss-forbid-overwrite`。服务器不在阿里云上时，两个地址都填外网的 `https://oss-cn-heyuan.aliyuncs.com`（或只填 `ATOMD_S3_ENDPOINT`）。App 不是网页，存储桶不需要设置跨域（CORS）。

`docker compose up -d` 后看 `docker compose logs sync`：服务启动时会写入并读回一个检查文件（`atomd-check`），地址、桶名或密钥不对时直接报错退出，不会等到设备上传时才发现。它还会试一次不覆盖写入，存储不支持时在日志里提醒。

**建议给存储桶开版本控制**，再加一条生命周期规则：旧版本保留 30 天后删除。这样误删或被覆盖的文件，30 天内都能找回。开了版本控制，服务在确认上传时会记下这个文件的版本号，以后发给设备的下载地址都锁定这个版本：即使有人用还没过期的上传地址覆盖了文件，设备下载到的仍是原来的内容。给本服务的密钥要有读取指定版本的权限（AWS `s3:GetObjectVersion`，阿里云 `oss:GetObjectVersion`），但不要给彻底删除版本的权限（`s3:DeleteObjectVersion` / `oss:DeleteObjectVersion`）。这样就算服务器被攻破，旧版本也删不掉。阿里云 OSS 开了版本控制后不再执行防覆盖设置，启动日志会说明这一点，这是正常的。

上传的都是设备上加密过的密文，对象存储的服务商也看不到内容。从本机硬盘换到对象存储时，旧文件不会自动搬过去：要么把 `files` 数据卷里的文件按原名传到桶里的同一文件夹，要么从空的服务端重新开始。

不用对象存储时也是同一套流程：设备拿到的地址指回本服务（`/v1/blobs/…`），服务把文件写到 `files` 数据卷。重启服务会让还没用完的地址失效，设备会自动重新要。

## HTTPS

从公网访问时需要 HTTPS。没有现成反向代理的话，[Caddy](https://caddyserver.com) 最省事，它会自动申请和续期证书：

1. 域名解析到这台机器，放行 80 和 443 端口。
2. `.env` 里设 `ATOMD_BIND=127.0.0.1`，`docker compose up -d`。
3. 把 `Caddyfile.example` 里的域名改成你的，用它运行 Caddy（`caddy run --config Caddyfile.example`，或装成系统服务）。

已经有 Nginx、Traefik 等也可以，转发到 `127.0.0.1:8787` 即可，记得允许 WebSocket（`/v1/events`）。文件存在本机硬盘时，上传经过代理：单个文件最大 8 MiB，代理的请求体上限要不小于它（Nginx 的 `client_max_body_size 9m`）。

## 备份与恢复

要备份两样东西：数据库和密文文件。两者要一起备份、一起恢复。文件存在对象存储里时，打包数据卷只得到数据库，文件用对象存储自己的备份或复制功能。

**SQLite**：数据库文件和密文文件都在 `files` 数据卷里。先停服务，让两者停在同一时刻，再打包整个数据卷：

```sh
docker compose stop sync
docker compose run --rm -v "$PWD":/backup --entrypoint tar sync -czf /backup/atomd-data.tgz -C /data .
docker compose start sync
```

恢复到一套新部署：

```sh
docker compose run --rm -v "$PWD":/backup --entrypoint tar sync -xzf /backup/atomd-data.tgz -C /data
docker compose up -d
```

**PostgreSQL**：

```sh
docker compose exec -T db pg_dump -U atomd -Fc atomd > atomd-db.dump
docker compose run --rm -v "$PWD":/backup --entrypoint tar sync -czf /backup/atomd-files.tgz -C /data .
```

恢复到一套新部署（先 `docker compose up -d db`，等数据库起来）：

```sh
docker compose exec -T db pg_restore -U atomd -d atomd --clean --if-exists < atomd-db.dump
docker compose run --rm -v "$PWD":/backup --entrypoint tar sync -xzf /backup/atomd-files.tgz -C /data
docker compose up -d
```

备份里都是密文，没有恢复密钥解不开；但它也是你笔记的唯一副本之一，请放在安全的地方。各设备本地也有完整的笔记。

## 升级

```sh
docker compose pull
docker compose up -d
```

各版本的改动见 [Releases](https://github.com/ryzencool/atomd-sync-server/releases)。新版本启动时自动升级数据库结构。服务端不支持降级：旧版本发现数据库比自己新时会拒绝启动。

## 目前的限制

- 单实例：不要对同一个数据库同时跑多个服务实例（实时通知不跨实例；SQLite 的文件也只能由一个服务进程使用，`invite` 这类命令可以同时运行）。
- 删掉的密文文件暂时不会自动回收，占用只增不减（传了一半、没完成的上传会自动清掉）。
- 还不能把一个库共享给另一个账号。

## 许可证

AGPL-3.0-only。修改后对外提供服务，需要同样公开修改后的源代码。
