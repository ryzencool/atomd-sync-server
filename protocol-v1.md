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
| POST `/session/refresh` | 本机预览以刷新凭证作 Bearer，无查询参数。复核设备和账号后轮换访问和刷新凭证，旧 WS 关闭。返回结构同 exchange；刷新凭证不可重用，不延长绝对截止时间 |
| DELETE `/session` | 撤销当前登录的访问及刷新凭证并关闭相关 WS，不影响其他会话 |
| GET `/session` | 根据绑定凭证返回 `{accountId, deviceId}`，不接受查询参数。此处 deviceId 是安装实例 UUID，不是每库的 syncDeviceId |
| GET `/storage` | 仅当前账号，禁止查询参数。返回 `{accountId, storage}`，无个人额度记录时 `storage` 为 null，否则为 `{quotaBytes, usedBytes, reservedBytes, writableUntilMs, expired}`。时间是可空的 Unix 毫秒，是否到期以服务端为准 |
| GET `/devices` | 仅当前账号，禁止查询参数。返回 `{accountId, devices: [{deviceId, createdAtMs, current}]}`，只含未撤销安装实例，恰有一个本机。登记时间为 Unix 毫秒，不表明设备在线 |
| DELETE `/devices/{deviceId}` | 撤销当前账号的另一安装实例及其所有会话，保留每库的设备记录和 Head。无查询参数，幂等 204；本机 409，其他账号与未知目标均 404。不是远程擦除或密钥轮换 |
| GET / POST `/vaults` | 列出有效成员的库；新建提交 syncVaultId、加密名称、format、包装后的 vault.key。事务中创建库、owner 和初始记录，重复 ID 不覆盖现有数据 |
| GET `/vaults/{v}/state` | 同一读快照返回 revision、keyEpoch、全部 heads、device records、迁移标记；授权后按 If-None-Match 返回 304。不得暴露空 Head |
| PUT `/vaults/{v}/devices/{syncDeviceId}` | 首次原子绑定安装实例并写入加密设备记录；已绑定只能由原设备更新，不得认领未绑定的导入记录 |
| PUT `/vaults/{v}/heads/{syncDeviceId}` | `{expectedVersion,operationId,keyEpoch,head}`，首发版本 0；返回 `{version,revision}` |
| GET / PUT `/vaults/{v}/records/{key}` | key 为无填充 base64url 编码的原始键，仅接受表中白名单；普通更新只允许 owner 以版本条件修改包装密钥和兼容格式，迁移与 GC 保留专用流程 |
| POST `/vaults/{v}/objects/prepare` | 批量 `{key,size}`，逐项返回 existing、busy 或 `{uploadId,expiresAt,uploadUrl}` |
| POST `/vaults/{v}/objects/complete` | 按 key 和 uploadId 确认实际上传，重复完成同一上传不再计费 |
| POST `/vaults/{v}/objects/download` | 仅为 ready 记录返回短期只读授权或本地流 |
| GET `/vaults/{v}/entries?prefix=...&cursor=...` | 合并三类存储，按原始键排序分页，返回 key、字节数、修改毫秒时间；游标绑定库和前缀，客户端取齐全部页。精确查询用 key 代替 prefix |
| WS `/events` | 仅向有效成员发送 `{type:"vault.changed",vaultId,revision}`；重连、前台恢复和定时兜底均重新读 state |

`Remote` 映射：`heads/<hex>` 和 `devices/<hex>` 分别映射到 vault_heads 两列，`heads/moved` 属于 vault_records，`objects/`、`packs/` 使用 storage_objects。普通客户端不开放 delete，未支持的操作明确报错。建库是专用原子接口，不能逐条转发通用初始化 put。不得允许通过任意 key 绕开专用接口。

## 必须满足的事务与恢复条件

1. 按计费账号、库、成员、设备、目标行的固定顺序锁定所需记录；事务内重新核对状态和绑定。新建与转让必须保证恰好一个有效 owner，v1 不支持转让。唯一索引只保证上限。
2. 申请上传时按物理键去重，锁配额行，检查 `used + reserved + size <= quota` 并预占。客户端不能指定物理路径。每次上传使用唯一临时路径；验证大小并冻结不可改写的最终对象后，事务内只允许匹配且未过期的 pending → ready，同时将预占转为用量。旧授权不可覆盖已完成的数据。清理任务按同一锁序释放过期预占，延后回收孤立临时对象。降级可超额但禁止新增。按 ready/deleting 对账用量，按 pending 对账预占。
3. 先上传对象，再上传 pack 索引，最后发布 Head。服务端无法验证加密引用图；客户端负责完整性验证。对已有 ready 键不盲目覆盖：同一逻辑对象密文可能不同；损坏需专用修复流程，v1 暂不支持原位替换。不得按年龄删除历史对象。
4. 发布锁定库和对应 Head；相同最近 operationId 且版本、epoch、内容匹配时返回既有版本和当前库 revision。其余旧请求返回 409，客户端重读再合并。每次可见状态变更（含设备、成员、记录）在同一事务推进 revision；提交后再通知。通知丢失不影响正确性。
5. 401/403 → Auth；跨租户不可见 → 404；409 条件冲突重读；429 → Busy + Retry-After；配额用尽 → 507 Quota；临时故障 → 503 Transient；参数无效 → 400 Permanent。日志不得记录授权 URL、token、密文正文或恢复材料。

## 实时通知语义

在 `/v1/events` 的 HTTP Upgrade 请求头发送 Bearer，不在 URL 中传令牌。服务端在返回 101 前建立订阅，客户端收到 101 后再刷新库列表和已挂载库的 state，避免先拉取再订阅造成空窗。`vault.changed` 只含 `type`、服务端 UUID `vaultId` 和十进制字符串 `revision`；它不是增量日志、写入条件或授权凭据。可能重复、乱序或缺失；合并提示后按 HTTP 结果决定是否需要同步。新库需要刷新列表，不自动解锁或挂载。WebSocket 不接收业务写入，不传文件名、正文、密钥或 Head。握手 401/403 停止重试，其他断线退避重连。
