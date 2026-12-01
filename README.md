# 实训网关策略与通讯证据

校区网安值班员按明确的实训网段、服务地址、DNS 主机名、TLS 证书公钥指纹和课期准备放行策略。每台网关有独立的策略代际和收录序号。控制端分开显示已安排、已应用、已拒绝和已关闭的策略。上传顺序有缺口时可在网关侧保留待交接材料，直到收到对端签发的收录证明。

工具在隔离环境中处理本地通讯元数据和已核验的证据。网关端提供参考裁决，实际部署由可信采集或执行组件传递来源地址、目的地址、端口、主机名、TLS 验证结果和公钥指纹。参考裁决不打开网络连接，也不替代真实网关的报文过滤和 TLS 校验。示例使用文档地址和虚构域名。

## 安装与验证

使用 Python 3.11 或以上版本和 SQLite 3.37 或以上版本。程序使用标准库。从项目根目录运行。

```sh
python3 -m campusguard --help
python3 -B -m unittest discover -s tests -v
python3 -m compileall -q campusguard
PYTHONPATH=. python3 -B tests/acceptance.py
```

最后一条在临时目录通过真实的控制端、网关端和文件交接命令完成一次策略发布，收录网关证据并检查发现的偏差。

## 现场运行

数据文件和交换目录须由操作系统权限保护。用 `new-key` 为各个网关生成独立密钥，密钥由两端分别安全保管，交换目录只放普通报文文件。HMAC 用于鉴别报文内容和通讯方向，报文仍需要存放于受限目录。网关和控制端是该密钥的信任范围。目录复核记录包含操作人的说明，直接调用本地命令的权限由操作系统控制。

```sh
mkdir -p local/keys local/exchange
python3 -m campusguard control --db local/control.sqlite init
python3 -m campusguard gateway --db local/north.sqlite init
python3 -m campusguard new-key local/keys/north-edge.secret
python3 -m campusguard new-key local/keys/south-edge.secret
python3 -m campusguard control --db local/control.sqlite catalog-import --keys local/keys --input fixtures/training.json
python3 -m campusguard gateway --db local/north.sqlite enroll north-edge --key local/keys/north-edge.secret
```

1. `control draft` 接受 `release`、`note`、`targets`、`from`、`until` 和 `grants`。许可含 `segment`、`endpoint`、`from` 和 `until`。时间为 UTC Unix 秒，含起点，到终点即失效。策略最长七天，空许可清单表示默认全部拒绝。目录中端点的地址、端口和指纹列表是明确允许集合。
2. `catalog-import` 的网段可带 `access`（接入归属）。同一网关只在两段都登记了不同 `access` 时才接受地址重叠；未登记归属的重叠仍按原规则拒绝。已在册的网段可以在原地址上补登记或修订 `access`，变更记入操作流水。`preview` 的 `segment_changes` 会显示这类分组变更。
3. `preview` 返回与当前确认策略相比增加、减少和变更的许可，`probe` 可用 `at` 和 `flow` 的数组比对具体通讯。每个网关先用 `review` 取得待复核摘要，再用 `approve` 导入 `release`、`gateway`、`approval_digest`、`reviewer` 和 `rationale`。父策略或目录发生变化时重新检查，不沿用过期复核。下发前可收回复核。
4. `schedule` 为已复核策略安排下发。如果指定多个网关，同一次排程整体成功或回退。每台网关同一时刻允许一项未确认交付。用 `exchange send-plan` 导出，用 `exchange take-plan` 收取。新代际在网关应用时立即接替父策略，尚未到新策略起点时会拒绝通讯。签收失败或超期拒绝不改变已应用代际。
5. 在网关用 `sample` 批量裁决带 `source`、`address`、`port`、`host`、`transport`、`tls_verified`、`pin` 和可选 `access` 的本地通讯元数据。实际执行组件可用 `record` 提供 `flow` 和 `actual` 对象。`access` 是接入侧给出的可信隔离归属，必须与已安装策略中登记的归属一致；未登记的归属按 `unknown_access` 拒绝，登记过但不含该源地址按 `access_mismatch` 拒绝。策略拒绝未知网段、非 TLS 通讯、未核验握手和证书指纹不符的会话。用 `hold` 暂停本地放行，下一次成功应用新代际后恢复。
6. 旧采集端只带源地址：只有当已安装清单中该地址只落在一个网段时才推断归属继续兼容；同一地址出现在多个网段时返回 `attribution_unresolved`，不猜测、不放行。
7. 用 `exchange send-reports`、`take-reports`、`take-confirmation` 交付报文。报文按连续序号正常收录，相同签名报文重送得到相同的收录凭证。控制端如已收录但尚未写出回执文件，只需重新交付原转包。每个文件名绑定网关和序号范围，已有不同内容不覆盖。也可用 `gateway outbox`、`control upload`、`gateway confirm` 直接交接 JSON。
8. 接管人员可查 `delivery-chain`、`fleet`、`coverage`、`arrivals` 和 `triage`。`triage` 卡片带 `class`（该通讯的可信接入归属）和 `verify`。当时的通讯缺归属且无法唯一认定时，记录列为 `attribution_pending`，`class` 为空且不按实际放行分摊给任何班级；`--access` 只筛选已归班的记录。`coverage --access` 可按归属查看已确认范围。正处置中的异常会按优先级显示。查到异常后可登记复核及关闭，关闭记录不清除网关策略差异。覆盖统计来自已确认策略和时间窗，通讯证据是否完整应另查收录进度。
9. 后来送达的可信接入证据（同一源地址、目的端，带 `access` 的通讯报文）会关联到待核实记录：原记录的观察时刻、源前缀、目的端、当时实际裁决和当时生效代际保持不变，另附该时段按此归属可以确认的期望裁决与范围。`evidence-detail` 和 `triage` 卡片中的 `late_evidence` 可查关联序号；关联写入操作流水。迟到的证据不补造放行，也不改写原来的例外类别。


## 存档与状态核对

`control backup --output <存档路径>` 生成一致性副本，`control --db <存档路径> inspect-archive` 验证引用、策略摘要和收录边界，已有文件不会被覆盖。控制端可用 `checkup-request` 请求网关给出独立的短时状态证明，网关用 `checkup-reply` 回传，控制端通过 `checkup-verify` 比较网关实际已见代际、本地已确认上传和收录流水。状态证明只提供诊断，不补造正常策略签收或通讯证据。存档用于调查和比对。
