# 开发说明

给想读代码、改代码或排查问题的人。部署看 [SELF-HOSTING.md](../SELF-HOSTING.md)；接口细节看 [protocol-v1.md](../protocol-v1.md)；只有官方服务用到的部分（Dino ID 登录、按权益定额度、Apple 推送、每天的下载上限）在 [OFFICIAL.md](OFFICIAL.md)，自部署不用看。

## 运行

```sh
ATOMD_DATABASE_URL=postgres://atomd:密码@127.0.0.1:5432/atomd \
ATOMD_DATA=/var/lib/atomd-sync \
cargo run --locked
# 或者一个 SQLite 文件：ATOMD_DATABASE_URL=sqlite:///var/lib/atomd-sync/sync.db
```

启动时先把数据库结构升级到当前版本（`schema_migrations` 表记录；PostgreSQL 带咨询锁，多个实例同时启动也只升级一次），再监听 `ATOMD_LISTEN`（默认 `127.0.0.1:8787`）。数据库必须是本服务独占的空库：发现里面已有别的表时拒绝启动，不会动它们。比数据库结构旧的服务端也拒绝启动。收到 SIGINT/SIGTERM 时处理完手上的请求再退出。

| 变量 | 说明 |
| --- | --- |
| `ATOMD_DATABASE_URL` | `postgres://用户:密码@主机:端口/库名`，本服务独占的库；或 `sqlite:///绝对路径.db`，本服务独占的文件（没有就新建） |
| `ATOMD_DATA` | 存放密文文件的绝对路径（不用对象存储时） |
| `ATOMD_S3_ENDPOINT` 等 | 密文文件存到兼容 S3 的存储桶，见下面「文件传输」和 [SELF-HOSTING.md](../SELF-HOSTING.md) |
| `ATOMD_LISTEN` | 监听地址，默认 `127.0.0.1:8787`；容器里是 `0.0.0.0:8787` |
| `ATOMD_QUOTA` | 每个新账号可用的字节数；空着表示不限 |
| `ATOMD_GRANT_SECONDS` | 设备上传、下载文件的地址多久有效（秒，1 至 3600），默认 900 |
| `ATOMD_SIGN_IN` | `code`（默认，登录码）；`dino` 只有官方服务用，见 [OFFICIAL.md](OFFICIAL.md) |

子命令：`atomd-sync-server migrate` 只升级数据库；`atomd-sync-server invite [--days N]` 打印一个新账号的邀请码（默认 7 天有效）；`--help`、`--version`。

公开接口 `GET /v1/info` 返回 `{service:"atomd-sync", version, signIn, push, readKeys}`，App 连接前用它确认对方是 atomd 同步服务、用哪种方式登录。`/healthz` 总是 200；`/readyz` 在数据库可用且表齐全时 204。

## 登录

**登录码（`ATOMD_SIGN_IN=code`，自部署默认）**：一次性码，80 位随机数写成 16 个 Crockford base32 字符，显示为 `XXXX-XXXX-XXXX-XXXX`，大小写、空格和横线都不影响。库里只存它的 SHA-256。

- 服务第一次启动、还没有账号时，在日志里打印一个 7 天有效的邀请码。用它登录会新建账号。
- `atomd-sync-server invite` 随时再发邀请码（每个码建一个新账号）。
- 已登录的设备调 `POST /v1/session/codes`（App 里「同步 › 在另一台设备登录」）得到一个 10 分钟有效的码，登录到同一个账号；每个账号同时最多 5 个未用的码。用 Dino ID 登录的服务也一样，只是第一台设备要登录 Dino ID。
- 兑换：`POST /v1/session/exchange`，`Authorization: Bearer <登录码>`，请求体 `{}` 或 `{"device":"<上次的设备 UUID>"}`。码先在独立事务里作废，再建会话，所以失败了也不能重用。

用 Dino ID 登录（`ATOMD_SIGN_IN=dino`）只有官方服务用，见 [OFFICIAL.md](OFFICIAL.md)。

两种方式兑换后都一样：给出的设备仍属该账号且未撤销时沿用（库的 Head 绑定在设备上），否则新建设备；返回 `{accessToken, expiresIn, refreshToken, refreshExpiresIn}`。
1. 资源接口和 WebSocket 只用 `accessToken`（最长一小时）。每次访问都复核账号、设备和资源权限。库里只存令牌摘要。
2. `POST /v1/session/refresh` 只接受 `Authorization: Bearer <刷新凭证>`（自首次登录起最长 30 天）。原子替换两份凭证；旧刷新凭证保留到新的访问凭证第一次被用到（`prior_refresh_hash`），此前可再续一次，只有最后一次给出的有效。旧访问令牌和旧 WebSocket 失效。
3. `DELETE /v1/session` 撤销本次登录的两份凭证，并通知它的 WebSocket 关闭；不删设备，也不影响其他登录。

**只读钥匙**（`src/read_keys.rs`）不是登录：只有调用 `App::reader` 的四个读接口认它，其余接口用 `App::device`，一律 401。新接口默认就不认；测试从路由表里取出所有路径，用钥匙逐个试一遍。接口见 [protocol-v1.md](../protocol-v1.md)「只读钥匙」。

**每天的下载上限**（`src/limits.rs`）默认关闭，见 [OFFICIAL.md](OFFICIAL.md)。计数是下载事务里的最后一条语句，同一份上限的请求只在这一条到提交之间互相等待；之后不要再加别的查询。

## 两种数据库

PostgreSQL 用于官方服务和多实例部署；SQLite 用于单进程的自部署，不用另起数据库。每条语句只按 PostgreSQL 的 SQL 写一遍，`src/db.rs` 第一次用到时把它改写成 SQLite 的写法（行锁去掉，时间函数和区间换成毫秒，`encode(…,'hex')`、`starts_with` 等换成对应函数）；遇到不认识的写法直接 panic，SQLite 测试会跑到它。两边写法差太多的语句用 `sql!(pg: …, sqlite: …)` 各写一份。表结构各有一套迁移：`migrations/postgres/`、`migrations/sqlite/`。

SQLite 只开一个连接，事务排队执行，所以不需要行锁；事务一开始就拿写锁（`BEGIN IMMEDIATE`），同一个文件上另开的进程（如 `invite`）会等它而不是中途失败。日志预写（WAL），每次提交都落盘（`synchronous=FULL`）。ID 是 16 字节 BLOB，时间是 1970 年以来的毫秒数。一个文件只能由一个服务进程使用。

退出登录、续期和撤销设备在提交的事务里发 PostgreSQL 通知（`pg_notify`，频道 `atomd_session_ended`）；每个实例用一条单独的连接监听，该设备的 WebSocket 立即复核并断开，多个实例共用一个库时也一样。监听连接断开重连后，所有 WebSocket 各复核一次。另外每 30 秒复查一次，发现过期的访问令牌。

## 文件传输

文件（密文对象和 pack）的字节不经过本服务转发：服务只发短期地址，设备直接把文件传到存储、从存储取。只有这一条路，小文件也一样。完整的请求和返回见 [protocol-v1.md](../protocol-v1.md)「文件传输」。

1. `POST /v1/vaults/{id}/objects/prepare`，一批最多 512 个 `{key,size}`：已有的回 `existing`；要传的回上传地址（`url`、`method`、`headers`、`expiresAt`）并预占额度；同键不同大小 409，额度不足 507。
2. 设备向地址发 PUT，只带给它的请求头，不带登录凭证。
3. `POST …/objects/complete`：服务核对存储里的实际大小，转为 ready，预占转为已用。重复完成无害。
4. `POST …/objects/download` 换下载地址，设备直接 GET。

地址默认 15 分钟有效（`ATOMD_GRANT_SECONDS` 可改），预占是它的两倍。后台每分钟（或更短）释放过期的预占，并删掉传了但没完成的文件。

`GET /v1/vaults/{id}/entries?prefix=packs/` 列出已提交的文件，也支持 `objects/` 或 `objects/xx/`。每页最多 100 条，使用返回的非空 `nextCursor` 作为下一页的 `cursor`。不含 Head 和小记录。

文件在存储里的名字是服务生成的随机 `upload_id`，不用逻辑键、文件名或用户 ID。地址背后：

- 本机硬盘（`ATOMD_DATA`；测试时 `$ATOMD_TEST_SOCKET/atomd-test-objects/`）：地址指回本服务的 `/v1/blobs/{令牌}`。令牌用进程启动时生成的随机密钥签名，绑定上传 ID、读或写、大小和到期时间；所以重启服务会让发出去的地址失效，设备会重新要。写入先写临时文件、落盘，再以不覆盖的方式改成正式名字。
- 兼容 S3 的存储桶（`ATOMD_S3_ENDPOINT` 等，见 [SELF-HOSTING.md](../SELF-HOSTING.md)）：地址是 AWS Signature V4 预签名 URL，签入 `content-length`，并尽量要求桶不覆盖已有对象（`If-None-Match: *`，阿里云 OSS 用 `x-oss-forbid-overwrite`）。本服务连桶的地址和设备用的地址可以不同（OSS 内网 / 外网）。启动时写入并读回 `<前缀>/atomd-check`，失败即退出并说明原因；再试一次不覆盖写入，桶不支持时在日志里提醒。桶开了版本控制时，`complete` 记下对象的版本号（`storage_objects.version_id`），之后的下载地址都带 `versionId`，覆盖写入不会改变设备下载到的内容。

签名用 AWS 文档里的样例（含预签名 GET 的样例）校验；集成测试用回环模拟的 S3 核对每个请求的签名和条件写入。更换后端不会自动迁移旧文件。

## 设备与 Head

- `PUT /v1/vaults/{id}/devices/{syncDeviceId}`：`{"record":"<base64>"}`。同步设备 ID 是 32 位小写 hex，不是登录设备 UUID。首次写入绑定当前安装实例；重复提交相同字节不增加 revision。只有原安装实例能更新绑定的记录。
- `PUT /v1/vaults/{id}/devices/{syncDeviceId}/removed`：正文就是加密的移除标记（二进制，1 至 16384 字节）。库的可写成员能移除任一设备；每台设备一条，先到的为准，重复提交不增加 revision。只存标记，不删记录和 Head，也不拦该设备之后的写入。
- `PUT /v1/vaults/{id}/heads/{syncDeviceId}`：`{"expectedVersion":"0","operationId":"<非零 UUID>","keyEpoch":1,"head":"<base64>"}`。设备记录和 Head 解码后分别限 16 KiB。成功返回当前 `{version,revision}`，两者为十进制字符串。超时重试需保留原请求（包括原密文和操作 ID），只对最近一次成功发布去重；收到 409 时重读状态并检查绑定、代次和版本，不得直接提高版本重试。
- `GET /v1/vaults/{id}/state`：返回 `{revision,keyEpoch,devices,heads,removed,moved}`。设备和 Head 数组按 `syncDeviceId` 排序，尚未发布的设备不产生空 Head。`removed` 为 `{syncDeviceId,record}` 数组。`moved` 为迁移标记的 base64 或 null。可用上次 ETag 发送 `If-None-Match`，已授权且未变化时返回 304。

客户端仍须先上传所有对象再发布 Head；服务端不解密或验证对象引用图。登录安装实例由本地配置预置，尚无线上设备注册或密钥轮换功能。

## 实时提示（单实例）

`GET /v1/events` 升级为 WebSocket。与 HTTP 接口使用相同的 Bearer 请求头，不接受任何查询参数。每个安装实例可用一条连接接收该账号所有有效成员库的事件，包括自己的提交。创建库、更新设备记录或发布 Head 在事务成功提交后推送；幂等重试、对象上传和失败请求不推送。示例：

```json
{"type":"vault.changed","vaultId":"9fc5886b-242a-41a0-a63e-69b28a902b50","revision":"1842"}
```

服务端按账号分发，推送前复核设备、账号及成员资格。连接建立后立即发 Ping，此后每 25 秒复核身份并检查 Pong。客户端也每 25 秒发 Ping，60 秒内既没收到 Ping 也没收到 Pong 就重连，所以不主动发 Ping 的服务端（Cloudflare 版）也能保持连接。每账号缓冲 128 条，接收端落后超过缓冲范围、写超时或身份失效会断开。库的变更提示只在本进程内分发：没有历史回放、跨进程消息总线或跨区域推送，所以目前只支持单实例。客户端须在连接后重新读取 HTTP 状态；不能假定消息必达或有序。

## 撤销安装实例与退出登录

退出登录只移除当前登录的令牌对。撤销设备会在独立同步库标记该安装实例的 `revoked_at`，并在同一事务删除该设备的所有动态会话，提交后清除本进程的固定测试令牌。再次使用旧授权码、固定令牌或重启服务都不能绕过设备状态检查。撤销与授权码兑换通过设备行锁排序；两台设备互撤时按 UUID 顺序加锁并复核调用者，避免同时撤销双方。跨进程即时通知尚未实现。

撤销是停止该安装实例对所有 Vault 的后续访问，不是远程擦除。它不删除账号、成员、设备绑定、Head、密文或本地文件，不轮换密钥，也不能收回已经下载的数据或保证撤回已开始的请求。若怀疑密钥泄漏，仅撤销设备不够。

只想让一台设备不再同步某个库，用上面的移除标记，它不影响登录。

## Cloudflare Workers 版

`cloudflare/` 用 TypeScript 在 Cloudflare Workers 上重写了本服务：所有状态在一个 SQLite Durable Object 里，密文文件在 R2，WebSocket 挂在 Durable Object 上。接口、状态码和 JSON 和本服务一致，App 不用改。`cloudflare/test/contract.test.ts` 是只走 HTTP/WebSocket 的契约测试，在 `cloudflare/` 下 `npm test` 跑 Worker（本机 `wrangler dev`），`npm run test:rust` 跑本服务；改接口时两边都要过。部署和区别见 [cloudflare/README.md](../cloudflare/README.md)。

## 测试

用本地镜像试一整套：`docker build -t ghcr.io/ryzencool/atomd-sync-server:dev .`，然后在 `deploy` 下 `ATOMD_VERSION=dev docker compose up -d`（换个 `ATOMD_PORT` 和项目名就不会和别的冲突），App 里选「自己的服务器」。

`cargo test` 在临时文件夹里的 SQLite 上跑一遍所有接口（登录码、库、Head、文件传输、加设备、续期、撤销），文件传输分别跑本机硬盘和回环模拟的 S3，不需要数据库服务。PostgreSQL 的集成测试需要本机 PostgreSQL 工具。下面用当前用户在空的临时目录运行，只开 Unix socket；测试在随机 schema 里跑迁移、约束和接口测试，成功后删掉该 schema。

```sh
(
  set -eu
  d=$(mktemp -d /tmp/atomd-test.XXXXXX)
  initdb -D "$d/db" -U atomd_test -A trust --encoding=UTF8 --locale=C
  pg_ctl -D "$d/db" -l "$d/pg.log" -o "-k $d -p 5432 -c listen_addresses=''" -w start
  trap 'pg_ctl -D "$d/db" -m fast -w stop' EXIT
  createdb -h "$d" -p 5432 -U atomd_test atomd_sync_test
  ATOMD_TEST_SOCKET="$d" cargo test --locked -- --include-ignored
)
```

### 测试适配器（只用于一次性测试库）

设了 `ATOMD_TEST_SOCKET`（测试库的 socket 目录，密文放在其下 `atomd-test-objects/`）时，可用 `ATOMD_TEST_TOKENS`（固定令牌，`[["<64 位十六进制令牌>","<设备 UUID>"]]`）或 `ATOMD_TEST_GRANTS`（一次性授权码）代替正式登录，不能和 `ATOMD_DATABASE_URL` 同时设。这些值不要提交，也不要用于生产。

`ATOMD_TEST_GRANTS` 为 `[["<64 位十六进制授权码>","<issuer>","<subject>","<设备 UUID>"]]`：启动时登记到 `preview_grants`（只存摘要，五分钟有效，首次兑换即作废），按可信配置匹配已有账号和设备，不建账号、不改额度。固定令牌模式不开放兑换和续期。

## 只读容量对账

[`reports/storage-drift.sql`](../reports/storage-drift.sql) 是供维护者在独立同步测试库的只读事务中手动运行的单条查询，不接入服务启动、定时任务或用户 API。它按 Vault 的计费账号汇总对象索引，以 `ready/deleting` 核对已用，以全部 `pending` 核对预占。结果仅列账面偏差或存在到期预占的账号。`expired_reserved` 已包含在 `indexed_reserved`，不要重复相加。

此查询需要扫描对象索引，优先在离线副本运行。它不修账、不释放预占、不访问磁盘或对象存储；空结果也不能证明物理对象没有缺失或孤立。
