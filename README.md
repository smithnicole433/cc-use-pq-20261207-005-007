# 转诊检测报告安全交换台

两个机构各自运行一套交换台，通过签名密封件和签名回执传递已签发报告。转诊操作员只在本地登记对端机构、公钥及收发许可。发送方可以取出待寄密文，接收方核验受众、来源、许可、病例范围和报告修订链后决定收取、暂存或拒绝。外部传送由宿主或操作员负责，交换台不发起网络请求。演示使用合成病例及临时密钥。

## 运行及组织

项目使用 Node.js 22.23.4、内置 SQLite 和密码模块，依赖锁文件为空依赖。

    npm test
    npm run build
    npm run demo
    node bin/desk.js --help

演示启动两个独立 SQLite 账本，补充报告先抵达时接收方签发暂存回执；重开账本后接收前序，再重审补充报告并签发正式回执。发送侧核对回执后才标记送达。演示同时验证原密文重复来件及两端的审计一致性。

`desk/clinic.js` 导出 `ExchangeDesk`，以数据库路径、机构身份对象和可选毫秒时钟初始化。调用是同步的，宿主应在完成操作后调用 close。命令行可为每一机构生成单独的私有身份文件。identity-new 只向标准输出返回公开机构卡，私有文件以 0600 创建，已有文件不覆盖。正常操作用 --db 与 --identity 指定文件，JSON 请求可用文件路径或短横线读标准输入。Unix 系统上，命令行要求数据库所在目录及私有文件仅限本用户访问。

宿主或操作员必须使用另经核验的渠道交换公钥卡，并确保操作人已经过机构内部授权。库调用者负责为私钥、数据库及 SQLite 附属文件实施访问权限。两端原始报告存放在本地账本中，传输密封并不提供本地磁盘加密。文件至少包含送、收机构标识、送件标识、时间及密文长度等通信元数据。演示和测试的报告类别与内容均为合成示例。

## 许可、签发与送件

标识以 ASCII 字母或数字开始，最多 80 字符，可含字母、数字、点、下划线、连字符。时间为整数 Unix 毫秒。一次成功变更包含业务数据及其审计记录。

| 操作 | 输入和业务结果 |
|---|---|
| card、peer-add、peers | 获取本机构公钥卡，登记或查看对端。卡字段 institution、signPublic、boxPublic，分别为机构标识及两把公钥的规范 Base64 DER SPKI。重复登记同一卡可重试，异钥不能覆盖。 |
| grant-add | id、direction（in 或 out）、peer、referral、subject、purpose（consultation 或 continuity）、starts、ends、allowance（1–100）。两侧分别登记彼此机构以及一致的业务标识和用途。时间区间含起点、不含终点，最长 90 天。许可编号在同一方向内唯一。 |
| issue | report、referral、subject、expectedVersion、content。首次 expectedVersion 为 0，修订必须提供当前版本。content 含 kind（synthetic-lab-summary）、summary，以及可选 note。签发记录包含其完整规范摘要以及前序摘要。病例及转诊不能随修订换绑。 |
| prepare | grantId、report、version、ttlMs。检查发送授权后为一个版本创建限定有效期的密封件，消耗一次许可额度。相同许可及报告版本重复准备返回原送件身份，期限也保持原值。 |
| offer | message。返回原密封件并记录取件次数。同一在途件重试不生成新密文。成功取出不表示对端收到；终态、撤回、暂停或到期时不返回密文。 |
| grant-withdraw | id、direction、reason。停止本地适用的后续授权。发送侧登记撤回及停发在一个事务中完成。 |
| peer-disable | institution、reason。停用对端并停止尚未完结的本地送件；对端记录保留以核验历史回执。 |

发送方停发只约束本地继续取件，已在外传输中的包仍可能依接收端自身许可办理，因此随后可登记核验成功的业务回执，同时保留本地停发原因。接收方已正式收取的报告继续保留原回执和版本历史。两端的额度各自独立，接收侧仅在正式采用新的版本时扣减。

## 签名密封、接收与回执

JSON 由 exchange/wire.js 规范化，对象键按 UTF-16 字典序，数组保留顺序，标量按 Node JSON 编码。密封件版本 referral-envelope/1，外部含 header、ciphertext、tag、signature。header 含 from、to、message、issued、expires、ephemeral、nonce。临时 X25519 密钥和收件机构 X25519 公钥建立共享秘密，HKDF-SHA256 派生 AES-256-GCM 密钥，头部作为附加认证数据；发送机构以 Ed25519 签名覆盖协议标识和完整头部、密文、认证标签。协议正文包含 grantId、purpose、report；密文上限 64 KiB。签名不符或未登记者产生错误，未核验的正文不成为业务记录。密封件最长七天，到期不再应用。

receive 直接接收密封件对象。接收方使用本地许可办实际收取。前序缺失、许可尚未登记或尚未生效、报文时间前移超过五分钟时保留待重审密文并签发 DEFERRED。接收方为每对端保留至多 1000 个待重审件，第 1001 个没有待重审空间的报文得到明确拒绝。范围不符、到期、许可撤回、超额、报告冲突或对端停用有明确终局。相同发端和送件标识绑定相同密封件；改写报文不能覆写已登记收件。一份已经办理完的相同来件返回原回执。其他许可下重新寄送完全相同的已收报告得到 ALREADY_CURRENT。

retry 以 peer 和 message 重审待处理密文。必须重新判断本地许可、时间和修订依赖。缺少前序时不会越过前序提升当前报告。expire 可按 peer 和 limit 分批处理到期记录，分别返回本地停发标识和应交还对端的已签回执。

回执格式 referral-receipt/1，包含 body 与 signature。body 字段为 from、to、message、packetHash、outcome、reason 和 time，签名覆盖协议和正文。outcome 为 APPLIED、ALREADY_CURRENT、DEFERRED 或 REJECTED。ack 接收回执对象并校验签名、身份、送件摘要和是否确有取件记录。暂存回执可被正式回执接替，原终局不可改写；重复回执返回原结果，较旧的暂存回执也不能将终局退回。

## 查询与校验

- outgoing 与 incoming 可按 peer 查询，可对送件筛 state 或对收件筛 deferred，limit 默认 100。
- outgoing-detail 按 message、incoming-detail 按 peer 与 message 返回状态及目前的已签回执。
- report 按 peer、report 查询已正式收取的当前版本，可指定 version 核查历史。timeline 按 referral 查询签发版本列表，添加 peer 后查看该对端的本地接收历史。
- referral 以 referral 和 peer 给出该转诊与对端相关的许可、当前报告摘要与发送状态，视图只含必要的办理索引及状态。
- audit 支持 after 和 limit 分页。verify 核对审计链、SQLite 引用、送件签名、待重审密封件、回执、报告修订链及许可额度。
- SQLite 使用 WAL、外键与同步提交。写事务获取写锁并验证本地办理时钟不倒退。独立单位的数据库绑定既定公钥卡。对历史数据的验证依赖本地可信存储和受保护的备份，摘要链用于查出损坏和可核查的不一致。

## 双路安全交付（提前保管与独立解封授权）

远程会诊排期后，实验室可先把报告密文送到接诊医院登记保管，患者授权在另一条独立路径上后到。两条路径顺序可以颠倒，任一条单独到达都不能得到报告正文。普通密封件（prepare/offer/receive）与本机制并存、互不影响。

### 角色与密钥分工

- 实验室与医院沿用机构身份（Ed25519 签名钥 + X25519 密封钥）。
- 独立病例授权员是第三角色，由 `bin/officer.js identity-new` 生成**只有 Ed25519 签名钥**的身份，没有 X25519 密封钥，账本中只登记授权元数据与报告摘要，任何材料都不含报告正文、双层密文或解封密钥。授权员能确认一笔授权，但没有报告阅览权。
- 双方通过 officer-add 各自登记同一授权员公钥卡（字段 institution、signPublic）。

### 两层加密与两条路径

报告正文先由随机 DEK 做 AES-256-GCM 加密（custody-report 上下文绑定 custodyId 与报告摘要），DEK 再由实验室为本原件生成的独立 32 字节解封密钥 K 封装（dek-wrap 上下文额外绑定目标医院）。保管密封件 custody-envelope/1 以医院 X25519 公钥做 ECIES 外层密封，内层只含 sealedReport、dekWrap 与报告元数据摘要：医院用机构私钥只能打开外层核对来源并登记保管，K 不在该路径，仅凭机构私钥与先到密封件无法得到正文。

授权路中，授权员对决定书 officer-decision/1 签名，决定书明确绑定 authorizationId、custodyId、reportDigest、目标医院 target、本地许可 grantId 与有效期。实验室核对后把 K 放入授权令 release-warrant/1（另一封 ECIES 密封件）送医院。解封时 openReportLayers 要求 custodyId、目标医院、报告摘要全部匹配，K 才能解开 DEK 封装，再通过报告修订链核验后正式收取。

| 操作 | 输入和业务结果 |
|---|---|
| officer-add、officers | 登记或查看独立授权员公钥卡。重复登记幂等，异钥不能覆盖。 |
| custody-prepare | grantId、report、version、ttlMs。检查发送许可后生成双层密封的保管件并消耗一次发送额度，同一许可与版本重复准备返回原 custodyId。 |
| custody-offer、custody-receive | 取出保管密封件；医院核验来源、路由、本地许可后登记为 HELD（许可缺失或未生效为 DEFERRED 可重审），签发 custody-receipt/1 的 CUSTODY 回执。实验室确认回执后即掌握“保管”事实，无需为等授权重发密文。 |
| authorization-request、authorization-review-packet | 实验室按 custodyId 发起授权申请，并取出只含元数据与摘要的送审包交给授权员。 |
| 授权员 review、revoke | `bin/officer.js` 确认授权或撤销，签名材料回传实验室；授权员全程接触不到正文。 |
| authorization-cancel | 实验室在授权令发出前取消申请，取消后不能签发授权令。 |
| warrant-issue、warrant-receive | 实验室凭授权员决定书签发授权令；医院先于密文收到时登记 WARRANT_HELD 并可经 custody-status 查询原件是否尚未来到，密文后到自动解封；密文先到则授权令到达时解封。 |
| unseal | 在两路材料均已到达但需要显式办理时，按 peer、custodyId 解封并正式收取，重复办理幂等且不重复扣额度。 |
| revocation-receive、revocation-notice | 授权员撤销后，医院与实验室分别登记。未解封的授权令变为 REVOKED，后到的授权令被 REJECTED；已正式采用的原件返回 REVOKE_STANDING/ALREADY_ADOPTED，授权与保管终局保持 ADOPTED，绝不记成对端材料被收回。 |
| custody-status、custody-incoming、warrants、delivery-facts | 医院查询保管/授权状态；实验室按 peer、report 取得三事实：custodyProvided（保管）、releaseProvided（授权材料实际提供）、formallyAdopted（正式采用）。 |

### 绑定、隔离与持久化

- 授权令的 target 绑定具体医院，另一医院收到路由即被拒；reportDigest 与 custodyId 绑定具体原件，另一报告的授权令无法替代解封（REPORT_DIGEST_MISMATCH / WARRANT_MISSING）；已撤销而未发出的授权、被取消的申请都不能用于解封。
- 解封仍要求医院本地有效的 in 许可（范围、窗口、用途、额度），许可暂缺时保管件停在 DEFERRED，补齐后 custody-retry 续办。正式采用只扣一次接收额度。
- 所有保管件、授权令、授权状态、回执均落 SQLite 并进入审计链；关闭重开后 HELD/DEFERRED/WARRANT_HELD 状态保持，未集齐两路时重启仍不能解封，集齐后续办。verify 额外核对保管密封件、授权令、授权状态与三事实额度，篡改保管摘要会被 INTEGRITY 拒绝。
- 回执 custody-receipt/1 用 kind 区分 CUSTODY、WARRANT、REVOCATION 三类，outcome 取值随类别约束；自动解封由保管路触发时，医院另附一张 WARRANT/ADOPTED 回执供实验室推进正式采用事实。
