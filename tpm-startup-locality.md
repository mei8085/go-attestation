# TPM Startup Locality：事件日志解析、重放与远程证明结论的传递分析

- 分析对象：本仓库 `github.com/google/go-attestation`（分支 `task/560`，基线提交 `da186e3`），核心代码 `attest/eventlog.go`、`attest/attest.go`、`attest/eventlog_workarounds.go`、`attest/attest-tool/attest-tool.go`。
- 外部规范依据：TCG PC Client Platform Firmware Profile（PFP）Family "2.0"，Level 00 Version 1.06 Revision 52（2023-12-04）§10.4.5.3、§3.3.4.1「Method for measurement」、§3.3.1/§3.3.2；以及 r1.05 v23（代码注释引用的版本）§10.4.5.3。规范 PDF 为本次分析期间从 `medias.cdn.trustedcomputinggroup.org` 下载的只读材料，与代码隔离存放于 `/srv/fb2/tmp/u02l-fb/untrusted-fim/`，未放入工作区。
- 所有代码结论均用两种方式交叉验证：① 直接阅读源码；② 在无第三方依赖的独立模块 `/srv/fb2/tmp/u02l-fb/locality-probe/` 中逐函数镜像 `eventlog.go` 的 locality 逻辑并运行 9 组断言（全部 PASS）；③ 仓库自带测试 `TestVerifyAll`、`TestStartupLocalityEvent` 及 `attest` 包全量测试在离线工具链 `GOTOOLCHAIN=local GOPROXY=off go1.26.11` 下全部通过。

---

## 1. 背景与问题陈述

同一台机器的同一条启动链（相同的事件摘要序列）在 TPM 以不同 startup locality 执行 `TPM2_Startup` 时，PCR0 的最终承诺值不同，因为 PCR0 的**初始值不是全零，而是把 locality 字节放在哈希长度缓冲的最后一个字节**。同时，记录该事实的 `StartupLocality` 事件是 `EV_NO_ACTION`，**不参与 PCR 扩展**，它只是给日志解析者看的说明。

因此需要回答两个问题：

1. 日志里"声明了 locality"、重放器"按该值重放成功"、以及"远程证明可信"分别意味着什么，三者的边界在哪里。
2. 当 `StartupLocality` 事件重复出现、或出现在异常位置（首个 PCR0 扩展之后）时，现有接收语义如何处理，兼容性影响是什么，承诺关系如何复算，以及合理的收紧边界。

---

## 2. 代码事实：locality 如何从日志进入重放并最终影响证明结论

### 2.1 解析与识别

- `ParseEventLog`（`attest/eventlog.go:552`）把每条日志条目解析成 `rawEvent`，不区分可信与不可信字段。
- `startupLocalityEvent`（`attest/eventlog.go:411-420`）判定一个事件是否为 StartupLocality 标记，条件全部满足才返回 `(locality, true)`：
  - `index == 0`（必须挂在 PCR0 上）；
  - `typ == EV_NO_ACTION (0x03)`；
  - `data` 长度恰为 17，且前缀为 NUL 结尾签名 `"StartupLocality\x00"`；
  - 末尾 locality 字节 `<= 4`。
  - 任何一条不满足（挂在别的 PCR、类型不对、缺 NUL、locality=5 等）都返回 `false`，即该事件被当作普通 `EV_NO_ACTION` 忽略，**不会报错**。

### 2.2 两条 locality 推导路径（关键）

代码里存在**两个独立**的 locality 消费者，扫描范围不同：

| 消费者 | 位置 | 扫描范围 | "胜出"规则 |
|---|---|---|---|
| `replayPCR` 内部局部变量 | `attest/eventlog.go:452-486` | 仅 PCR0 的事件，且只看**第一个扩展事件之前**的标记 | 最后一个有效标记胜出（last-wins），无标记则为 0 |
| `startupLocality(rawEvents)` | `attest/eventlog.go:424-431`，被 `VerifyAll` 调用（`eventlog.go:258`） | **整个日志**的所有事件 | 同样 last-wins，无标记则为 0 |

两条路径对"位置异常"的标记处理不一致（详见第 5 节），这是本次分析发现的最主要语义裂缝。

### 2.3 locality 如何变成 PCR0 的种子

- `extend`（`attest/eventlog.go:383-405`）在对一个 PCR 做**第一次**扩展（`replay` 尚为空）时，不使用全零，而是构造
  `b = 0x00...00 || locality`（locality 放在哈希缓冲**最后一个字节**，`eventlog.go:397-399`），再计算 `H(b || eventDigest)`。后续扩展退化为常规的 `H(prevReplay || eventDigest)`。
- `initialPCRValue`（`attest/eventlog.go:436-446`）给出未扩展 PCR 的初始值：
  - PCR0：`0x00...00 || locality`；
  - PCR 17–22（DRTM）：全 `0xFF`；
  - 其余 PCR：全 `0x00`。
  - 注意：对 PCR 17–22，这只是 `VerifyAll` 用来判断"未扩展"的初始值，**不是** `extend` 使用的种子（函数注释 `eventlog.go:434-435` 已明确）。
- `EV_NO_ACTION` 在 `replayPCR` 中一律 `continue`（`eventlog.go:468-473`），即 StartupLocality 事件本身从不写入 PCR，只更新局部 `locality` 变量。

### 2.4 重放判定与远程证明的接线

1. `replayPCR`（`eventlog.go:452-486`）只在 `len(outEvents) > 0`（该 PCR 至少有一个扩展事件）时才比较最终重放值与提供的 PCR 值（`eventlog.go:482-484`）。**若某 PCR 在日志中没有任何扩展事件，重放器对它提供的任何 digest 都返回成功**——它对该 PCR 不施加任何约束。
2. `EventLog.Verify`（`eventlog.go:222-243`）→ `replayEvents`，失败时再依次尝试 `eventlogWorkarounds`（仅 PCR5 的 EBS 注入，`eventlog_workarounds.go:70-92`）。workaround 通过 `clone()` 复制原始事件，不改动 locality 路径。
3. `EventLog.VerifyAll`（`eventlog.go:249-277`）在 `Verify` 之上补一条：对日志未解释的 PCR，要求其值等于 `initialPCRValue(p, startupLocality(wholeLog))`，否则计入 `unexplained` 并返回 `ReplayError`。
4. PCR 值本身的真实性由 quote 链路独立保证：`AKPublic.validateQuote`（`eventlog.go:290-381`）校验 AK 签名、nonce、quote 的 PCR 选择与所提供 PCR 的拼接摘要一致，并对匹配的 PCR 置 `quoteVerified`。`attest/tpm.go:458-480` 的本地 `attestPCRs` 在出证时就先做一次该校验。
5. 推荐的远程证明组合写在 `PlatformParameters` 注释（`attest/attest.go:492-501`）：AK 可信 + `AKPublic.Verify()` 验签通过 + `ParseEventLog()` 成功 + `EventLog.VerifyAll()` 对固件日志应解释的 PCR 无错。`attest-tool` 的 selftest（`attest-tool/attest-tool.go:211`）目前只调用 `el.Verify`，**没有**调用 `VerifyAll`。

---

## 3. 三层事实的区分：声明、重放成功、远程可信

| 层次 | 事实内容 | 成立条件 | 不成立意味着什么 |
|---|---|---|---|
| L1 日志声明 | 日志中存在一个结构合法的 `StartupLocality` 事件，声称 `TPM2_Startup` 发自 locality L | 仅由 `startupLocalityEvent` 的**纯语法**判定（PCR0 + NO_ACTION + 17 字节 + 签名 + L≤4） | 无标记时代码默认 L=0；格式不符时标记被静默忽略，仍按 L=0 处理 |
| L2 重放一致 | 用 L 作为 PCR0 种子，按日志摘要序列重放，最终值等于**所提供的** PCR0 digest | PCR0 至少有一个扩展事件时，由 `replayPCR` 的最终比较（`eventlog.go:482`）给出 | 若 PCR0 **没有**扩展事件，`replayPCR` 不做任何比较，L2 实际为空；此时只有 `VerifyAll` 的初始值检查（`eventlog.go:264`）把 PCR0 绑定到 `0..0L` |
| L3 远程证明可信 | 所提供的 PCR0 digest 确实由持有 AK 的真实 TPM 在本次会话（nonce）中 quote | `AKPublic.Verify/VerifyAll` 验签 + nonce + PCR 摘要拼接一致（`eventlog.go:290-381`），且 AK 本身已绑定到该平台（EK/证书流程，本仓库不负责） | 验签失败则 PCR 值来源不可信，无论日志重放是否成功都不能采信 |

关键结论：

1. **L1 是不可信元数据。** 事件日志由主机软件维护，`rawEvent.typ`/`data` 都可被篡改（`docs/event-log-disclosure.md` 全篇即讲这一类脚枪）。一个 StartupLocality 事件本身不证明任何硬件状态。
2. **L2 只在"PCR0 存在扩展事件"时才把 L1 密码学地绑定到 PCR0。** 此时种子 `0..0L` 进入哈希链，伪造 L（例如真实 locality=3 却在日志里写 0）会使重放值与 quote 出来的真实 PCR0 不符，重放失败。独立探针第 1、8 组断言验证了这一点（见第 4 节）。
3. **当 PCR0 没有任何扩展事件时，L1 与 PCR0 之间没有哈希链绑定。** 此时：
   - `EventLog.Verify`（以及 attest-tool selftest 所用路径）对 PCR0 **零约束**，任意 digest 都通过（探针第 4 组）；
   - 只有 `VerifyAll` 额外要求 PCR0 == `0..0L`，而 L 仍取自日志自身的 last-wins 标记。该检查能挡住"非初始值"的 PCR0（例如被 DRTM/异常扩展过却没记日志），但它建立在 L1 声明之上，不是独立的硬件证据。
4. **L3 与 L1/L2 正交。** quote 只承诺 PCR 寄存器的字节，TPM quote 结构里没有单独的 locality 字段；locality 只能通过"PCR0 初始值末字节 = locality"这一约定间接体现。因此 locality 进入远程证明结论的唯一通道是：**quote 承诺的 PCR0 值** 与 **以日志声明 L 为种子的重放值/初始值** 相符。
5. 规范侧的信任来源是：PFP §10.4.5.3 规定 StartupLocality 事件"placed in the log before any event which extends PCR[0]"，目的是"allows a Verifier to initialize its internal PCR[0] state correctly"；§3.3.4.1 Method for measurement 规定了 locality 4/3 事件的记录顺序。也就是说，**规范把"先于首个 PCR0 扩展、全日志唯一"作为前置约束，验证者据此才可以把 L 当种子用**。代码没有强制这两个前置约束（第 5 节）。

---

## 4. 可复算的承诺关系

记号：哈希算法 `H`（如 SHA-256，长度 `n`）；`S(L) = 0x00…00 ‖ L`（前 `n-1` 字节为 0，末字节为 locality）；PCR0 上第 `i` 个扩展事件的摘要为 `d_i`；PCR17–22 的 DRTM 初始值 `O = 0xFF…FF`。

### 4.1 PCR0（唯一受 locality 影响的 PCR）

- 有 `k ≥ 1` 个扩展事件，首个扩展前生效的 locality 为 `L*`：

  ```
  PCR0 = H( H( … H( H( S(L*) ‖ d_1 ) ‖ d_2 ) … ) ‖ d_k )
  ```

  即 `v_0 = S(L*)`，`v_i = H(v_{i-1} ‖ d_i)`，`PCR0 = v_k`。
- 没有扩展事件时，硬件侧 PCR0 的初始承诺就是 `S(L*)` 本身（由 `VerifyAll` 的 `initialPCRValue` 检查强制；普通 `Verify` 不检查）。
- locality 仅在 `v_0 → v_1` 这一步进入链条，之后所有步骤与 locality 无关。

探针实测值（SHA-256，`d1=SHA256("first-extend")`，`d2=SHA256("second-extend")`，独立模块可复算）：

| 场景 | 公式 | 实测 PCR0（前 8 字节…完整值见探针输出） |
|---|---|---|
| L=3，单次扩展 | `H(S(3)‖d1)` | `521ef976…2487c769` |
| L=3，两次扩展 | `H(H(S(3)‖d1)‖d2)` | `e3381c48…d8cc2d4` |
| 同日志改按 L=0 重放 | `H(S(0)‖d1)` | 与上不匹配，重放失败 |
| 无扩展，`VerifyAll` 接受 | `S(4)` = `00…04` | 通过；`S(3)` 与任意非初始值被拒 |

### 4.2 其他 PCR

- PCR 1–16、23+：种子为全零 `Z = 0x00…00`，`PCR = H(…H(H(Z‖d1)‖d2)…)`，与 locality 无关。
- PCR 17–22：`VerifyAll` 用全 `0xFF` 判定"未扩展"；DRTM 启动序列会把它们重置，扩展链按实际事件重放，locality 不参与（`eventlog.go:438-439`）。

### 4.3 多哈希银行

每个银行独立用同一 `L*`、各自算法长度的 `S(L*)` 重放；`replayEvents` 对同一 PCR 索引的任一银行重放成功即视为该 PCR 通过（`eventlog.go:512-524`）。`TestVerifyAll` 的 "second bank" 用例（`eventlog_test.go:504-506`）说明：没有某银行摘要时，该银行只能靠同索引另一银行的成功"搭车"，否则其非初始值会被判失败。

---

## 5. 重复与位置异常的 StartupLocality 事件：现有接收语义

下列行为全部由独立探针 9 组断言确认（脚本 `/srv/fb2/tmp/u02l-fb/locality-probe/main.go`，输出与 `eventlog.go` 逐函数镜像一致）。

### 5.1 重复标记（首个扩展之前出现多个）

- `replayPCR`：每遇到一个合法标记就覆盖局部 `locality`，**最后一个胜出**。
- `startupLocality`（VerifyAll 路径）：同样全日志 last-wins。
- 探针第 2 组：日志 `[loc=3][loc=4][extend d1]` 只接受种子 `S(4)`，拒绝 `S(3)`。
- 与规范的偏差：PFP r1.06 §10.4.5.3 明确 "There SHALL be only one Startup Locality event recorded"。解析器不计数、不报错，把规范违例当成合法输入接受。

### 5.2 位置异常（标记出现在首个 PCR0 扩展之后）

- `replayPCR`：扩展一旦开始，`replay` 非空，之后的标记只会更新局部变量，但该变量再也不会被 `extend` 使用（种子只在第一次扩展时取一次）。因此**迟到标记被静默忽略**，重放仍按扩展时的 locality（默认 0）进行。探针第 3 组：`[extend d1][loc=3]` 只接受 `H(S(0)‖d1)`。
- `startupLocality`（VerifyAll 路径）：无视位置，全日志 last-wins。探针第 4 组：日志 `[loc=3][loc=4]` 且 PCR0 无扩展时，`VerifyAll` 接受 `S(4)`、拒绝 `S(3)`。
- **两条路径对同一份异常日志给出不同的 locality**：这是当前实现的内部不一致。它在"PCR0 有扩展"时通常不可见（迟到标记本就不影响哈希链），但在"PCR0 无扩展 + 存在迟到/重复标记"时会让 `VerifyAll` 的初始值判定依赖一个按规范不应存在的标记位置。
- 规范要求（r1.06 §10.4.5.3、§3.3.4.1）：标记必须先于任何 PCR0 扩展事件；r1.05 §10.4.5.3 用 "should be placed … before any event which extends PCR[0]"，r1.06 升级为 SHALL 级别的记录顺序（Method for measurement 第 2 步把 locality 4/3 事件排在 H-CRTM/SRTM 度量之前）。

### 5.3 非法或挂错位置的标记

- 挂在 PCR1、locality 字节 >4、缺 NUL、类型非 NO_ACTION：`startupLocalityEvent` 返回 false，事件被当作普通 NO_ACTION 跳过，locality 维持 0。探针第 5 组与 `TestStartupLocalityEvent`（`eventlog_test.go:514-531`）一致。
- 规范值域差异（证据，非代码缺陷）：r1.05 §10.4.5.3 只定义 0 与 3（"startup Locality can only be Locality 0 or Locality 3"，4 留给 H-CRTM 序列的语义在 r1.06 才正式入表）；r1.06 Table 42 定义 0/3/4，"Other values: reserved"。代码接受 0–4，因此 **locality 1、2 在 r1.06 下属于保留值却被接受**；而 4 的接受与 r1.06 一致、与 r1.05 字面表述存在代际差异。

### 5.4 兼容性影响评估

| 行为 | 现状 | 收紧后可能的兼容性风险 |
|---|---|---|
| 无 StartupLocality 事件 | 默认 L=0，覆盖绝大多数普通 PC（locality 0 启动） | 不应改动；强制要求标记会破坏海量存量日志 |
| 单一、位置正确的标记 | 正常 | 无风险 |
| 首个扩展前重复标记 | last-wins 接受 | 真实合规固件不会产生（SHALL 唯一）；拒绝风险低，但需先确认无厂商固件有"先占位后修正"的实际行为 |
| 首个扩展后的迟到标记 | 重放忽略、VerifyAll 全日志采信 | 拒绝/忽略迟到标记与 `replayPCR` 现状一致，对真实合规日志无影响；主要风险是与 `AppendEvents`（`eventlog.go:810-868`）拼接出的非标准日志的互操作 |
| locality 1/2 | 接受 | r1.06 保留值，拒绝有规范依据；但需确认无模拟器/测试固件产生这些值 |
| 普通 `Verify` 不约束未扩展 PCR0 | 任意 digest 通过 | 这是文档化行为（`eventlog.go:220-221` 注释明确"A PCR with no events in the log never causes an error"），收紧只能在 `VerifyAll` 或新增严格模式中做，不能改 `Verify` 的默认语义 |

---

## 6. 合理的收紧边界建议

按"规范有据、对合规日志零影响、不改变既有 API 默认语义"的原则排序：

1. **结构校验（低风险，建议优先）**：在解析或 `VerifyAll` 路径上，对 StartupLocality 标记增加规范一致性检查——
   - 全日志至多一个合法标记（r1.06 SHALL 唯一）；
   - 标记必须出现在该 PCR 索引的第一个扩展事件之前（r1.06 SHALL 顺序）；
   - locality 值域按目标规范版本限制：r1.06 下仅 {0,3,4}，拒绝 1、2 及 >4。
   违例时返回明确错误，而不是静默 last-wins/忽略。为兼容存量，可先以"警告/可选严格模式"落地，再转默认。
2. **统一两条 locality 路径（中风险，修复内部不一致）**：让 `VerifyAll` 使用的 locality 与 `replayPCR` 第一次扩展实际采用的 `L*` 同源（例如让 `replayPCR` 回传其使用的种子 locality，`VerifyAll` 复用之），消除"重放忽略迟到标记、初始值检查却采信迟到标记"的裂缝。
3. **保持 `Verify` 默认语义不变**：未扩展 PCR 不报错是其既有契约，收紧只放在 `VerifyAll`/新严格 API 后，避免破坏现有调用方（含 attest-tool）。
4. **不收紧"无标记默认 0"**：这是 locality 0 常态启动的兼容基础，规范也允许 locality 0 时 MAY 不记录。
5. 文档层面：在 `Event.Type`/`EventLog` 注释或 `docs/` 中明确写出"L1 声明仅在 PCR0 存在扩展、且经 `VerifyAll` 与 quote 绑定时才具备密码学意义；PCR0 无扩展时 locality 只是日志自述"。

---

## 7. 已取得的证据清单

### 7.1 代码证据（仓库内，可直接复核）

- `attest/eventlog.go:383-405`（`extend` 首次扩展使用 `0..0L` 种子）、`:407-431`（标记识别与全日志 last-wins）、`:436-446`（初始值，PCR17–22 全 0xFF）、`:452-486`（`replayPCR`，NO_ACTION 跳过、无扩展不比较）、`:249-277`（`VerifyAll` 的未解释 PCR 初始值检查）、`:290-381`（quote 验签与 `quoteVerified`）。
- `attest/eventlog_workarounds.go:70-92`：workaround 仅影响 PCR5，经 `clone()` 不触碰 locality。
- `attest/attest.go:492-501`：远程证明三要素的官方组合；`attest/attest-tool/attest-tool.go:211`：selftest 只用 `Verify` 不用 `VerifyAll`。
- `attest/eventlog_test.go:470-531`：`TestVerifyAll`（含 `0..03` 初始值接受、全零被拒、DRTM 全 0xFF 等）与 `TestStartupLocalityEvent`（locality 5/错 PCR/缺 NUL/错类型均判 false）。
- `attest/eventlog_test.go:206-222`（`TestParseShortNoAction`）与真实固件 `attest/testdata/short_no_action_eventlog`：一份 49 字节的 SHA1（TPM 1.2 格式）日志，**仅含一条挂在 PCR0 的 `StartupLocality\0\x03` NO_ACTION 事件、没有任何扩展事件**。这证明 locality 机制同时适用于 SHA1 银行，不依赖 crypto-agile 格式。
- `docs/event-log-disclosure.md`：事件类型等日志字段不可信的既有披露。

### 7.2 动态证据（本次新产生）

- 独立镜像模块 `/srv/fb2/tmp/u02l-fb/locality-probe/main.go`：9 组断言覆盖第 4、5 节全部承诺关系与异常场景，全部 PASS，输出含可复算的完整 SHA-256 摘要。
- 真实固件探针（临时单测，已删除）：对 `short_no_action_eventlog` 实测确认——`startupLocalityEvent` 识别为 `(3,true)`、`startupLocality` 全日志结果为 3；`VerifyAll` 接受 SHA1 PCR0 = `00..03`、拒绝全零 PCR0、而普通 `Verify` 对该未扩展 PCR0 的任意 digest 均放行。该结果与第 3 节 L2/L3 分层结论在真实日志上一致。
- 离线全量测试：`GOTOOLCHAIN=local GOPROXY=off go1.26.11 test ./attest/` 通过（含模拟器测试），证明分析基线与现有测试一致。

### 7.3 规范证据（外部下载，隔离存放）

- PFP r1.06 rev52 §10.4.5.3（PDF 第 146 页）：事件须先于任何 PCR0 扩展；SHALL 唯一；locality 3 或发生 H-CRTM 时 SHALL 记录、locality 0 时 MAY 记录；Table 42 值域 0/3/4，其他保留。
- PFP r1.06 §3.3.4.1「Method for measurement」（PDF 第 30–31 页）：H-CRTM 发生时先记 locality 4 事件再记 H-CRTM 哈希；无 H-CRTM 且 startup locality 为 3 时记 locality 3 事件；事件顺序 MUST 在启动周期间保持。
- PFP r1.05 v23 §10.4.5.3（PDF 第 114 页）：同事件 "should be placed … before any event which extends PCR[0]"，值域仅 0/3，用于"initialize its internal PCR[0] state correctly"。

---

## 8. 缺口与未决事项

1. **TPM 硬件层初始值规则未取得一手规范原文。** "PCR0 复位/Startup 后的内部初始值末字节等于 startup locality"这一规则的权威出处是 TPM Library Specification（Part 1/Part 3 的 PCR 初始化与 `TPM2_Startup` 章节），本次环境未能取得该文档；本报告把它作为代码实现（`extend`/`initialPCRValue`）与 PFP 间接表述共同支撑的事实，而非直接引文。
2. **真实硬件/完整启动日志验证不足。** 仓库 8 份 testdata 中仅 `short_no_action_eventlog` 含 StartupLocality 事件，而且它是一份 49 字节、只有一条 NO_ACTION、没有任何扩展事件的截断式 SHA1 日志（用途是 `TestParseShortNoAction` 的解析兼容性，而非重放）。其余 7 份（含 GCP shielded VM、Ubuntu/CoreOS、crypto-agile 等完整日志）均无该事件。因此 locality 3/4 与 H-CRTM 事件共存、多扩展链下种子生效等场景，仍只有合成输入（独立探针）覆盖，缺少真实 TXT/DRTM 平台的完整日志佐证。
3. **重复/迟到标记的真实固件 prevalence 未知。** 收紧建议 1、2 的兼容性判断基于"规范 SHALL 唯一且须先行，合规固件不会违例"的推断，没有厂商固件样本佐证；落地前建议在大规模真实日志上统计违例率。
4. **locality 1/2 的产生源未实证。** 代码接受 0–4 而 r1.06 保留 1、2；是否有模拟器或历史固件实际产生这些值，本次未核查（`tpmsim`/go-tpm-tools simulator 未做针对性探测）。
5. **git 历史不可用。** 工作区是深度为 1 的浅克隆（仅 `da186e3` 一个提交），无法追溯 locality 相关代码的引入原因与评审讨论，"last-wins 是否有意为之"只能依据码注释（`eventlog.go:423` "Like replayPCR, the last such event wins"）判断为**有意保持两路径一致的写法**，但其与位置约束的冲突未见说明。
6. **quote 结构本身不含独立 locality 字段**这一判断基于对 `validateQuote` 所解析的 `tpm2.AttestationData` 字段的阅读；未对照 TPM 2.0 结构体定义原文确认无其他可承载 locality 的字段（当前代码路径中确实没有任何 locality 读取）。
