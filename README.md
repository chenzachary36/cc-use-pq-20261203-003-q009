# 转运接入边界审查

为非急救转运协作的网络管理员提供离线分区检查。使用者登记合成终端、隔离承诺和逐阶段配置，核对关键服务是否仍可用、公网预约侧是否始终隔离，以及观察者提供的快照有没有偏离审批。程序只处理本地文件及本地记录库，提交配置不会向设备发出网络请求。

## 运行与角色

使用固定的 Node.js 22.23.4、内置 SQLite 和 Node 测试框架。项目无第三方包。运行 `npm test` 执行检查，`npm run build` 检查所有 JavaScript 语法，`npm run acceptance` 通过公开命令完成一轮临时变更和账簿审计，`npm run acceptance:handshake` 演示医院接收端同端口更换加密身份时的握手审查，`npm start` 查看原有分区审查全部操作，`npm run handshake` 查看加密握手审查命令。

数据库和输入文件由受信的本地用户通过系统权限保护。记录中的操作者编号表示在该受控环境登记的业务职责。初始化需要拓扑、承诺和 `operators`（每项含 `id` 与 `role`）。设计者用 `network` 提交，安全审查员用 `safety` 复核，独立观察者用 `observer` 登记设备配置快照。事务避免两份已批准的变更并行覆盖。已办理历史可复核，命令不会自动应用配置。

## 配置格式和判断

拓扑对象有三个数组。分区 `zones` 包含 `id`、`network`（规范 IPv4 CIDR）、`edge`（边界设备）。端点 `endpoints` 包含 `id`、`zone`、`address`。设备 `devices` 包含 `id`、`active`、`peers`、`routes` 和 `rules`。邻接双向登记，路由指定 `network`、`via`、`metric`。

连接先按所在设备的首条匹配规则处理，没匹配到即由默认策略阻断。规则填写 `id`、`action`、`source`、`destination`，可选 `protocol`（tcp/udp）、`ports`（首末端口，含边界）、`track`。筛选侧可以包含 `zone`、`network` 或两者，空对象匹配所有。明确允许的 TCP 规则可以登记当前连接的返回流量，该许可只在见过去向请求的同一边界生效。UDP 承诺验证单向。

路由采用最长前缀，之后按最小 metric 选择；若仍有不同的等优先下一跳，报告无法唯一判断。不可达、环路和设备离线都不足以证明分区政策生效。规则位置、路由原因以及 TCP 返回路径都可查询。拓扑指纹忽略设备、端点、分区、路由集合的输入顺序，保留规则顺序。

通信承诺填写 `id`、`source`、`destination`、`protocol`、`port`、`kind`（required 或 isolated）、`reason`，可选 `returnPort`。每一侧用一个 `endpoint` 或 `zone`。分区承诺展开为所有登记端点组合。阶段验证还保留初始展开的关键组合，防止终端迁出后静默缩小覆盖。

## 办理与审计

方案包含 `id`、`base`（已认可拓扑指纹）、`reason`、`stages`。每阶段包含 `id`、`reason`、`operations`，每项操作填写 `kind`、`target` 和 `value`。支持替换设备规则、替换路由、启停设备、迁移端点，动作名见源码中的配置合同。阶段作为一个设备配置观察点，所有阶段均须通过方可批准。

`observe` 输入为 `step` 与完整 `topology`。必须从上一认可阶段继续，按新报告核对通信结果和预计指纹。配置偏离时暂停整份变更，`restore-report` 对照最后认可快照列出配置差异和受影响承诺。恢复文件包含 `topology`、`reason`，经独立审查后可清除暂停并重新登记其余变更。实际偏离快照在账簿里保留。

`coverage` 将有 `id`、`source`、`destination`、`protocol`、`ports`、`owner`、`purpose` 的合成服务清单与承诺对照，找出未覆盖、冲突及缺少服务登记的范围。 `evidence` 为登记过的拓扑对照只读观察。观察集有 `snapshot`、`from`、`until` 与 `observations`，每行记录 `id`、`from`、`to`、`protocol`、`port`、`signal`、`observedAt`。明确的 blocked 还需填写观察设备 `device`；no-response 显示为证据不足。所有时间均用带三位毫秒的 UTC 字符串。

`history` 按游标核对哈希连续性，可提供另处保管的锚点。 `verify` 复核已存方案、快照、授权与账簿之间的一致性。退出码 1 表示命令或输入失败，2 表示检查发现问题，0 表示命令已办理。预检不代替设备实际观测，无源时间或丢包不能证明隔离策略。示例只包含合成网络和服务标识。

## 加密接入身份握手审查

医院接收端在相同服务端口更换加密接入身份时，链路可达（路由与访问规则）与握手符合双方承诺（协议范围、接收端身份、调度端组同意条件）分开判断。该子系统是独立的本地记录库与命令入口 `node bin/handshake.js`，只处理本地 JSON 与本地 SQLite，导入不回写来源文件、不发起网络请求；原有不要求加密元数据的通信承诺（`check`/`coverage`/方案办理）保持不变。

角色在初始化文件的 `operators` 中登记：`safety` 安全员登记政策，`observer` 可信观察登记员导入合成握手批次，`duty` 值班员读取审查结论。命令：

- `init 记录库 初始化文件`：初始化握手记录库，文件含 `topology`、`policy`、`operators`。
- `policy 记录库 安全员 政策文件`：登记或更新受保护服务政策（相同内容重放，不同内容留新政策版本并追加哈希事件）。
- `import 记录库 观察员 批次文件`：只读导入来源 `trusted: true` 的合成握手记录批次；批次号与记录编号全局去重。
- `review 记录库 [阶段编号] [拓扑文件]`：安全审查，输出每条连接的准入结论和每个阶段的判定；提供拓扑文件时用该快照做路由分析，不改变库内基线。
- `status 记录库`、`verify 记录库`（哈希链与政策/批次/记录一致性）、`history 记录库 [起始] [页大小] [锚点]`。

政策 `policy` 的关键字段：`service`（`source`/`destination` 各为一个 `endpoint` 或 `zone` 选择器、`protocol`、`port`，与拓扑和既有路径引擎共用）；`protocolScope`（`protocol: "tls"`、`minVersion`/`maxVersion` 取 `tls1.0`–`tls1.3` 有序范围、可选 `ciphers` 允许清单）；`identities`（每个接收身份含 `id`、`name`、`credential`（SHA-256 指纹）、`generation` 为 `legacy` 或 `new`）；`stages`（有序迁移阶段，含 `mode` 为 `legacy-only`/`coexist`/`new-only`、`activeIdentities`、以及本阶段 adoption 判定的 `target` 身份）；`groups`（调度端组含 `members` 线路终端编号与 `consents`，每条同意含 `identity`、`from`、`until` 有效窗口；一条线路只能属于一个组）。共存阶段必须同时活跃新旧两代身份。

导入批次含 `batch`、`source`（`id`/`kind`/`trusted`）、`from`、`until`（窗口最长 72 小时）和 `records`（最多 500 条）。每条记录含 `id`、`stage`（采集时所处配置阶段）、`line`（调度线路终端）、`observedAt`（三位毫秒 UTC，须在窗口内），可选 `to`、`protocol`、`port`、`reach`（`delivered`/`blocked`/`no-response`，仅作粗粒度传输事实）与 `handshake`。握手事实含 `completed`；已完成时记录 `version`、`cipher`、`peerIdentity`、`credential`、可选 `serverName`；未完成须给 `failure` 编号。

判定规则（`handshake/evaluate.js`，纯函数可单测）：

1. 先用登记拓扑对 `line → 接收端:端口` 做确定性路径分析（最长前缀、最小 metric、首条规则、TCP 返回路径）。路由不可达（含设备离线、无路由、环路、歧义、阻断、返回失败）的连接直接归 `route_problem`，不再把连接成功当作合规。
2. 路由通过后核对采集阶段：出示身份必须是该阶段 `activeIdentities` 之一；记录只按自身 `stage` 归属，旧身份观察不会被跨阶段拿来确认新身份阶段。
3. 核对协商版本落在允许范围、套件在允许清单（若登记）、服务名与凭据指纹和安全员登记的接收身份一致；任一事实不符归 `handshake_mismatch` 并给出原因码。
4. 缺少 `handshake` 或关键凭据（版本/身份/指纹，及清单模式下的套件）时结论为 `unknown`（`undecidable`），绝不判准入；握手明确未完成是否定事实，归不符合。
5. 线路必须属于明确同意的调度端组，且采集时刻落在该组对所出示身份的同意窗口内；无组、未同意或窗口失效均归 `handshake_mismatch`。
6. 单连接结论为 `admitted`/`denied`（带 `route_problem` 或 `handshake_mismatch` 桶）/`unknown`/`outside_scope`，值班员据此收到不同结论。

阶段判定按优先级汇总：存在路由类阻断 → `route_problem`（路由有问题）；否则存在握手类否定证据 → `handshake_mismatch`（握手事实不符合）；否则存在至少一条 `identity === stage.target` 的准入证据 → `pass`（已可以通过），满足证据可以来自另一条未变更的调度线路，不要求所有线路或服务同时确认；否则 → `undecidable`（尚缺可判定的事实），报告列出缺失原因，包括“目标身份没有有效证据，其他身份（如旧身份）证据不能替代”。因此新旧共存期只有按各自有效条件同意的组能继续；进入 `new-only` 后旧身份记录要么不归属该阶段、要么因身份不活跃构成不符合，停用旧身份只以新身份的实际有效证据为准。

`review` 输出逐连接 `decisions` 与逐阶段 `stages`（含 `routes`、`identityRollup`、`blockers`、`missing`、`satisfiedBy`）。CLI 退出码：0 全部阶段通过；2 审查发现非 `pass` 阶段或 `verify` 发现账簿问题；1 命令、输入或角色失败。

`examples/handshake/` 附有可直接试跑的合成输入（`init.json`、`records-mixed.json`、`records-trap.json`、`topology-broken.json`，均由 `examples/handshake-scenario.js` 生成）：

```sh
node bin/handshake.js init state/hs.sqlite examples/handshake/init.json
NODE_OPTIONS=--no-warnings node bin/handshake.js import state/hs.sqlite probe-observer examples/handshake/records-mixed.json
node bin/handshake.js review state/hs.sqlite            # 整批：coexist 判定 handshake_mismatch，退出码 2
node bin/handshake.js review state/hs.sqlite stage-new  # 新身份阶段凭备用线路证据 pass，退出码 0
node bin/handshake.js verify state/hs.sqlite
```

`examples/handshake-scenario.js` 提供合成拓扑、政策和九连接混合批次（五个准入、三种握手拒绝、一个无凭据未知）及旧身份反例批次；`examples/handshake-acceptance.js` 用真实 CLI 跑通初始化、角色拒绝、导入、差异化审查、路由故障覆盖、哈希核验和反例库，`npm run acceptance:handshake` 可直接复现值班员看到的不同准入结论。`tests/handshake.test.js` 覆盖上述全部判定、会话账簿与 CLI 退出码。
