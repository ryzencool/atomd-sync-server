# Sync Protocol v1（草案，部分已在本机实现）

协议版本与客户端 `format` 版本独立。首版只开放个人 Vault；不开放成员邀请、历史导入写入、远端物理删除和自动 GC。一个库固定一个区域。同步服务不持有解密密钥；对象大小、访问时间、成员关系等元数据对服务可见。

## 身份与标识

只接受受信任认证适配器校验过的身份（签发方、受众、时效、权限范围），用 `(issuer, subject)` 定位账号。服务签发绑定安装实例的会话；禁止以请求体提供的账号或设备 ID 作为身份。每次请求检查账号、设备、有效成员、角色、库状态。写入还需检查权益；订阅到期不妨碍读取导出。撤销会话时断开 WS；已签发的对象授权在到期前可能仍有效。

路由 `{v}` 使用服务端 UUID。原协议 VaultId、DeviceId 为 16 字节，线上以 32 位小写 hex 表示。DeviceId 每库独立，不等于安装实例 UUID。密文用标准 base64 或二进制流；64 位整数在 JSON 中用十进制字符串。

## HTTP `/v1`

| 方法、相对路径 | 契约 |
|---|---|
| POST `/devices` | 经登录授权注册安装实例，返回设备绑定会话 |
| POST `/session/exchange` | 本机预览用单次授权码换取设备绑定会话，返回 `{accessToken, expiresIn, refreshToken, refreshExpiresIn}`，两个有效期单位为秒，禁止缓存 |
| POST `/session/refresh` | 本机预览以刷新凭证作 Bearer，无查询参数。复核设备和账号后轮换访问和刷新凭证，旧 WS 关闭。返回结构同 exchange；旧刷新凭证在新的访问凭证第一次被用到时作废（`GET /session` 不算）：在那之前（响应丢失、手机在续期时休眠）可以用它再续一次，上一次给出的两份随即失效。不延长绝对截止时间 |
| DELETE `/session` | 撤销当前登录的访问及刷新凭证并关闭相关 WS，不影响其他会话 |
| GET `/session` | 根据绑定凭证返回 `{accountId, deviceId}`，不接受查询参数。此处 deviceId 是安装实例 UUID，不是每库的 syncDeviceId |
| GET `/storage` | 仅当前账号，禁止查询参数。返回 `{accountId, storage}`，无个人额度记录时 `storage` 为 null，否则为 `{quotaBytes, usedBytes, reservedBytes, writableUntilMs, expired}`。时间是可空的 Unix 毫秒，是否到期以服务端为准 |
| GET `/devices` | 仅当前账号，禁止查询参数。返回 `{accountId, devices: [{deviceId, createdAtMs, current}]}`，只含未撤销安装实例，恰有一个本机。登记时间为 Unix 毫秒，不表明设备在线 |
| DELETE `/devices/{deviceId}` | 撤销当前账号的另一安装实例、其所有会话和它新建的只读钥匙，保留每库的设备记录和 Head。无查询参数，幂等 204；本机 409，其他账号与未知目标均 404。不是远程擦除或密钥轮换 |
| GET / POST `/vaults` | 列出有效成员的库；新建提交 syncVaultId、加密名称、format、包装后的 vault.key。事务中创建库、owner 和初始记录，重复 ID 不覆盖现有数据 |
| GET `/vaults/{v}/state` | 同一读快照返回 revision、keyEpoch、全部 heads、device records、移除标记 `removed: [{syncDeviceId, record}]`（0.5.0 起）、迁移标记；授权后按 If-None-Match 返回 304。不得暴露空 Head |
| PUT `/vaults/{v}/devices/{syncDeviceId}` | 首次原子绑定安装实例并写入加密设备记录；已绑定只能由原设备更新，不得认领未绑定的导入记录 |
| PUT `/vaults/{v}/devices/{syncDeviceId}/removed` | 0.5.0 起。正文是加密的移除标记（1 至 16384 字节的二进制，否则 400）：库的任一可写成员都能移除任一设备，不要求该设备在这台服务上写过东西（库搬过来时带着旧标记）。每台设备一条，先到的为准，重复提交返回当前 revision，不改内容。不删设备记录和 Head，不影响登录（该设备新建的只读钥匙会失效，见「只读钥匙」），也不阻止该设备继续写：停不停由它自己的客户端看到标记后决定。返回 `{version:"0",revision}` |
| PUT `/vaults/{v}/heads/{syncDeviceId}` | `{expectedVersion,operationId,keyEpoch,head}`，首发版本 0；返回 `{version,revision}` |
| GET / PUT `/vaults/{v}/records/{key}` | key 为无填充 base64url 编码的原始键，仅接受表中白名单；普通更新只允许 owner 以版本条件修改包装密钥和兼容格式，迁移与 GC 保留专用流程 |
| POST `/vaults/{v}/objects/prepare` | 一批文件要上传：逐项返回已有、上传地址或拒绝，并预占额度。见下文「文件传输」 |
| POST `/vaults/{v}/objects/complete` | 一批上传已送达：核对大小后转为 ready，预占转为已用；可重复 |
| POST `/vaults/{v}/objects/download` | 一批要下载：逐项返回下载地址或不存在 |
| GET / PUT `/blobs/{token}` | 服务端自己存文件时（本机硬盘、Worker 的 R2）发出的地址；令牌即权限，不带 Bearer |
| GET `/vaults/{v}/entries?prefix=...&cursor=...` | 合并三类存储，按原始键排序分页，返回 key、字节数、修改毫秒时间；游标绑定库和前缀，客户端取齐全部页。精确查询用 key 代替 prefix |
| GET / POST `/vaults/{v}/read-keys` | 列出、新建只读钥匙。见下文「只读钥匙」 |
| DELETE `/vaults/{v}/read-keys/{keyId}` | 删除一把只读钥匙，立即失效；没有这把也是 204 |
| WS `/events` | 仅向有效成员发送 `{type:"vault.changed",vaultId,revision}`；重连、前台恢复和定时兜底均重新读 state |

## 只读钥匙

给一个程序读一个库用，代替设备登录：不过期、不轮换，只能读，只限一个库，随时可删。`GET /info` 里有 `"readKeys": true` 的服务才支持。

**新建** `POST /vaults/{v}/read-keys` `{"name"}` → 201 `{"id","key","name","createdAt"}`。`key` 是 `atr_` 加 64 位小写十六进制，只在这个响应里出现一次，服务只存它的 SHA-256。`name` 去掉首尾空白后 1 至 64 个字符，否则 400；它以明文存在服务上，不要放库名。每个库最多 10 把，超出 409。

**列出** `GET /vaults/{v}/read-keys` → `{"keys":[{"id","name","createdAt","lastUsedAt","device":{"id","current","syncDevices"}}]}`，按新建时间排序，含库的全部钥匙。时间是 Unix 毫秒字符串；`lastUsedAt` 没用过时为 null，每把每小时最多更新一次。`device` 是新建它的安装实例：`id` 是它的 UUID（即 GET `/devices` 的 `deviceId`），`current` 表示是不是调用者自己，`syncDevices` 是它在这个库登记过的 syncDeviceId（可能为空，按 id 排序）。服务不知道设备名：名字在 `state` 里这些 syncDeviceId 的加密设备记录中，由客户端解开。

**删除** `DELETE /vaults/{v}/read-keys/{keyId}` → 204。

这三个接口只接受设备的登录凭证，库的任一有效成员都能用；非成员 404。

**使用**：`Authorization: Bearer atr_…`，只在四个读接口有效，返回和设备读取时相同：GET `/vaults/{v}/state`、GET `/vaults/{v}/records/{key}`、GET `/vaults/{v}/entries`、POST `/vaults/{v}/objects/download`。用在别的库 404；用在其他任何要登录的接口 401。

钥匙以新建它的账号的身份读取。账号被停用、不再是库的成员，或库已删除时，钥匙失效；失效、已删和不存在的钥匙一律 401。

新建它的设备被**另一台**设备移除时，钥匙在同一事务里失效，免得丢失的设备留下后路：

- DELETE `/devices/{deviceId}`：该安装实例新建的全部钥匙失效。
- PUT `/vaults/{v}/devices/{syncDeviceId}/removed`：在这个库登记过该 syncDeviceId 的安装实例，它新建的这个库的钥匙失效；标记早已存在时也一样。没有安装实例在这台服务上登记过该 syncDeviceId 时，服务不知道是谁，不影响任何钥匙。

设备自己退出登录、会话过期、在同一安装实例上重新登录、自己标记自己，都不影响钥匙。在这个库登记过的 syncDeviceId 全都已被标记移除的安装实例，新建钥匙返回 403；重新加入（登记新的 syncDeviceId）后可以。移除标记不是退出登录：设备的登录还在，它就仍能重新加入；要彻底挡住一台设备，用 DELETE `/devices/{deviceId}`。

订阅到期不妨碍读取，和设备一样。删除前已签发的下载地址在到期前仍可用。日志和错误信息不得包含钥匙。

## 文件传输

文件（`objects/`、`packs/` 下的密文）的字节不经过同步服务转发的接口：服务只发短期地址，设备拿地址直接上传或下载。只有这一条路，小文件也一样。

键是原始键（不编码），仅允许 `objects/xx/<62 hex>`、`packs/<32 hex>` 及对应 `.idx`，均为小写。一批 1 至 512 个互不相同的键，请求体最大 128 KiB；空批、超过 512、重复或无效的键整批 400，结构不对 422，过大 413。大小是十进制字符串，1 至 8 MiB；`"0"`、`"+1"`、`"1.0"` 等 400，超过 8 MiB 413。非成员 404；账号已不可写 403；服务端为 0.1.0（没有这些接口）时 prepare 返回 405。

**prepare** `{"objects":[{"key","size"}]}` → `{"objects":[…]}`，与请求同序，每项为其一：

- `{"key","result":"existing"}`：已有同大小的 ready 文件，不用上传。
- `{"key","result":"upload","uploadId","url","method":"PUT","headers":{…},"expiresAt"}`：`expiresAt` 是 Unix 毫秒字符串（默认 15 分钟后）。`headers` 至少含 `content-length`（即申请的大小）；还可能有防覆盖的条件头（S3/MinIO/R2 用 `if-none-match: *`，阿里云 OSS 用 `x-oss-forbid-overwrite: true`）。同键同大小的上传仍在进行时，返回同一个 `uploadId`（并延长预占），先送达的为准，存储拒绝其余的。
- `{"key","result":"refused","error":409|507}`：409 是同键已有不同大小的文件（ready 或进行中）；507 是额度不足。

预占在 prepare 时加到账号的 `reservedBytes`，有效期是地址有效期的两倍，让慢的上传仍能完成。

**上传**：设备向 `url` 发 `method`，只带 `headers` 和正文，别的都不带，**尤其不带 Bearer**（服务自己的地址也不带）：地址本身就是权限。`url` 以 `/` 开头时是服务自己的地址，拼在服务地址（含路径前缀）之后；否则是完整地址，须为 https（服务本身用 http 时也可以是 http）。结果：2xx 已存；412（或 OSS 的 409）是已有人存过同一上传，视同送达；403 是地址过期或不对，重新 prepare；其余按状态码处理。服务自己的 `/blobs/{token}`：长度不符 400，没有长度 411，过期、方法不对或令牌无效 403，已存 412，存好 201。

**complete** `{"uploads":[{"key","uploadId"}]}` → `{"uploads":[…]}`，同序：

- `{"key","result":"ready"}`：服务核对了存储里的实际大小（S3 用 HEAD），pending 转 ready，预占转已用。已经 ready 的再完成一次也返回 ready，不重复计费。
- `{"key","result":"failed","error":404|409|507}`：404 是没有这个上传（预占已过期回收，或 uploadId 不对）；409 是文件还没到或大小不对（大小不对的会被删掉）；507 是转为已用时额度不够。失败不释放别的预占。

**download** `{"keys":[…]}` → `{"objects":[…]}`，同序：`{"key","result":"found","url","size","expiresAt"}` 或 `{"key","result":"missing"}`（不存在或尚未 ready）。设备向 `url` 发 GET，同样不带 Bearer；`url` 的规则同上传。下载地址不能用来上传。

服务可以给每天的下载量设上限（可选，默认没有；Cloudflare 版没有）：一个账号的所有设备合算，一个库的所有只读钥匙另外合算，按给出地址的文件大小计，用没用都算。用完后 download 整批返回 429，到下一个 UTC 日恢复；一批里一个文件都没找到时不计也不拒绝，所以上传前查重和其他接口照常。对只读钥匙带 `Retry-After`（到恢复的秒数）；对设备不带，设备当作 Busy，稍后再试，不得退出登录或当作文件丢失。

**回收**：服务定时（地址有效期和 1 分钟中较短者）释放过期的预占，删除对应的、已存但未完成的文件。

**日志**：上传和下载地址都是权限，设备和服务都不记录、不放进错误信息。

`Remote` 映射：`heads/<hex>` 和 `devices/<hex>` 分别映射到 vault_heads 两列，`heads/<hex>.removed` 属于 vault_removed_devices，`heads/moved` 属于 vault_records，`objects/`、`packs/` 使用 storage_objects。普通客户端不开放 delete，未支持的操作明确报错。建库是专用原子接口，不能逐条转发通用初始化 put。不得允许通过任意 key 绕开专用接口。

## 必须满足的事务与恢复条件

1. 按计费账号、库、成员、设备、目标行的固定顺序锁定所需记录；事务内重新核对状态和绑定。新建与转让必须保证恰好一个有效 owner，v1 不支持转让。唯一索引只保证上限。
2. prepare 按库和键去重，锁配额行，检查 `used + reserved + size <= quota` 并预占。客户端不能指定物理路径：存储里的名字是服务生成的 uploadId。上传地址绑定 uploadId、方法、大小和到期时间，并尽量要求存储不覆盖已有内容。complete 核对存储里的实际大小后，事务内只允许匹配且未过期的 pending → ready，同时将预占转为用量。旧地址不可覆盖已完成的数据。回收任务按同一锁序释放过期预占，并删除其已存的字节。降级可超额但禁止新增。按 ready/deleting 对账用量，按 pending 对账预占。
3. 先上传对象，再上传 pack 索引，最后发布 Head。服务端无法验证加密引用图；客户端负责完整性验证。对已有 ready 键不盲目覆盖：同一逻辑对象密文可能不同；损坏需专用修复流程，v1 暂不支持原位替换。不得按年龄删除历史对象。
4. 发布锁定库和对应 Head；相同最近 operationId 且版本、epoch、内容匹配时返回既有版本和当前库 revision。其余旧请求返回 409，客户端重读再合并。每次可见状态变更（含设备、成员、记录）在同一事务推进 revision；提交后再通知。通知丢失不影响正确性。
5. 401/403 → Auth；跨租户不可见 → 404；409 条件冲突重读；429 → Busy + Retry-After；配额用尽 → 507 Quota；临时故障 → 503 Transient；参数无效 → 400 Permanent。服务发出的上传、下载地址返回的 401/403 不是登录失效，不得让设备退出登录。日志和错误信息不得包含上传或下载地址、token、密文正文或恢复材料。

## 实时通知语义

在 `/v1/events` 的 HTTP Upgrade 请求头发送 Bearer，不在 URL 中传令牌。服务端在返回 101 前建立订阅，客户端收到 101 后再刷新库列表和已挂载库的 state，避免先拉取再订阅造成空窗。`vault.changed` 只含 `type`、服务端 UUID `vaultId` 和十进制字符串 `revision`；它不是增量日志、写入条件或授权凭据。可能重复、乱序或缺失；合并提示后按 HTTP 结果决定是否需要同步。新库需要刷新列表，不自动解锁或挂载。WebSocket 不接收业务写入，不传文件名、正文、密钥或 Head。握手 401/403 停止重试，其他断线退避重连。
