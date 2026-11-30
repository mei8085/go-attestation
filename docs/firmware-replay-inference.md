# 固件漏记退出引导事件后的兼容重放：证据来源分析

本文针对 `attest` 包在事件日志重放失败时用于兼容固件缺事件的机制，回答三个问题：

1. 兼容分支在什么条件下介入、它能"补"哪些 PCR 与事件；
2. 原始日志重放成功与兼容重放成功各自能给出什么证据；
3. 现有 API 输出是否足以让审阅者区分"日志中真实存在的事件"与"库补入的推断"，并给出在保留固件兼容性的前提下可审计的改造方案。

文中标注 **[源码]** 的结论可直接在代码中核实；标注 **[实测]** 的结论来自本次在本地对仓库测试数据执行的探针测试，不能当作上游/生产环境结果。

---

## 1. 结论摘要

* 兼容分支只作用于 **PCR 5**，只在 PCR 5 是"重放失败 PCR 集合"的成员时触发，且最多叠加**一个**候选方案（`TODO` 明示不可组合）。
* 它向事件日志末尾追加 2 或 3 个**合成 `rawEvent`**：数据为三条固定 ASCII 字符串，digest 为 `H(data)`（对日志声明的每个 hash 算法各算一份），事件类型未设置（取零值 `EV_PREBOOT_CERT`），sequence 接在最后一条原始事件之后。
* 原始重放成功证明"日志现有 digests 的折叠顺序能到达 TPM 所背书/给定的 PCR 值"；兼容成功只证明"日志中现存的前缀 + 一种规范化的 ExitBootServices 序列能到达同一 PCR 值"。后者的 EBS 事件从来不在原始字节中，digest 是常量哈希，**不携带任何来自 TPM 的新证据**。
* 当前 `Verify`/`VerifyAll` 在兼容成功时**丢弃** `ReplayError`，返回的 `Event` 与原始事件同类型、同 `Digest` 字段语义文档（"verified digest"），没有任何来源标记。仅凭 `[]Event` 的第三方审阅者无法区分；只有同时持有原始 `EventLog` 并比对 `Events()`/原始字节才可检测出差额。
* 重放本身只把 `Digest` 用于折叠，不校验 `Data` 是否等于 `H(Data)`（这对 `EV_EFI_ACTION` 等本可由 digest 钉住数据的类型同样成立）。因此即便日志里存在 EBS 字符串，也不能据其判断顺序或成功/失败状态——只有"该字符串事件的 digest 参与折叠"这一事实。
* 由于 PCR 值只对日志 digests 的最终折叠值作承诺，"攻击者删掉日志尾部真实的 EBS 事件"与"固件本来就没记录 EBS"在密码学上不可区分。因此正确做法是**标明推断、保留兼容**，而不是试图让库自行分辨；试图"补证据"是不成立的。
* 建议：为 `Event` 增加来源字段（`Raw`/`Inferred`），为验证结果增加 `WorkaroundsApplied`、`InferredEvents`、逐 PCR 实际命中的 hash 算法等审计报告；保留宽松的 `Verify` 以维持兼容，并辅以严格模式/报告 API；同步修订 `Event.Digest`、`PlatformParameters`、`attest-tool` 的措辞与序列化。

---

## 2. 兼容分支何时参与

### 2.1 调用链

| 步骤 | 位置 | 说明 |
| --- | --- | --- |
| 公开入口 | `attest/eventlog.go:222` `EventLog.Verify` | 先调用内部的 `e.verify(pcrs)`（`attest/eventlog.go:279-288`） |
| 重放 | `attest/eventlog.go:493` `replayEvents` | 对每个 `(PCR index, digest alg)` 调用 `replayPCR`（`:452-486`），任一组合成功即视为该 PCR 成功（`:512-524`） |
| 失败构造 | `attest/eventlog.go:526-536` | 存在失败 PCR 时返回 `ReplayError{Events: 全量原始事件, InvalidPCRs: 失败索引}` |
| 兼容介入 | `attest/eventlog.go:227-239` | 用**类型断言** `err.(ReplayError)`（不是 `errors.As`）判断；遍历 `eventlogWorkarounds` |
| 过滤条件 | `attest/eventlog.go:229` | 仅当 `ReplayError.InvalidPCRs` 包含候选的 `affectedPCR`（=5）才尝试 |
| 应用 | `attest/eventlog.go:232-235` | `e.clone()`（浅拷贝，`:169-182`）后 `wkrd.apply(el)`，向克隆追加 `rawEvent` |
| 判定 | `attest/eventlog.go:236-238` | 用同一组 `pcrs` 再跑一次内部 `verify`，**第一个**返回 nil 的候选直接返回其事件列表与 nil error |
| 兜底 | `attest/eventlog.go:242` | 所有候选都失败时返回最初那次重放的错误（候选失败信息被丢弃） |
| 上层 | `attest/eventlog.go:249-277` `VerifyAll` | 直接调用 `Verify`；随后的"每个 PCR 要么被重放解释、要么保持初值"检查作用于**含合成事件**的返回列表 |

**[源码]** 因此：

* 兼容分支对 `Verify` 与 `VerifyAll` 同时生效，客户端无法通过选择另一个公开入口回避它。
* 只有 `ReplayError` 会进入兼容分支。`replayEvents` 的非重放错误实际上只有 `checkUniquePCRs`（同一 index+alg 重复）这一处（`attest/eventlog.go:494-496`），它会被 `verify` 包装成 `pcrs failed to replay: ...`（`:282-285`），因此不触发兼容；`extend` 的失败在 `replayPCR` 内被转成"该 PCR 重放失败"（`:472-475`），仍属于 `ReplayError`。
* 若应用候选本身报错（如 `alg.cryptoHash()` 失败，`attest/eventlog_workarounds.go:52-55`），`Verify` 会返回 `failed applying workaround ...`，而不是原始的重放失败——错误语义会被替换。
* 兼容只在 `clone()` 上追加事件（`:232-235`），接收者 `e.rawEvents` **不被修改**；因此调用者在调用后仍可读到不含补入事件的原始列表。**[实测]** 对删去 EBS 后的 `EventLog` 调用 `VerifyAll`，其自身的 `Events()` 仍为 103 条，而返回值是 105 条。
* `VerifyAll` 的"未解释 PCR"检查基于兼容后的事件列表；兼容成功时 PCR 5 自然被视为已解释。

### 2.2 支持的 PCR 和事件

注册表见 `attest/eventlog_workarounds.go:70-92`，共三个候选，全部 `affectedPCR: 5`：

| 候选 id | 追加序列（追加到日志末尾，顺序固定） |
| --- | --- |
| `EBS Invocation + Success` | `Exit Boot Services Invocation`、`Exit Boot Services Returned with Success` |
| `EBS Invocation + Failure` | `Exit Boot Services Invocation`、`Exit Boot Services Returned with Failure` |
| `EBS Invocation + Failure + Success` | `Exit Boot Services Invocation`、`...Failure`、`...Success` |

`inject` 的构造细节（`attest/eventlog_workarounds.go:45-62`）**[源码]**：

* `data` = 上述字符串的原始字节；
* `digest`：对 `e.Algs` 中的每个算法各算一份 `hash(data)`；
* `index` = 传入的 PCR（固定 5）；
* `typ` 未赋值 ⇒ 零值 ⇒ `EventType(0)` = `EV_PREBOOT_CERT`（映射见 `attest/eventlog.go:62`）；
* `sequence` = "最后一条原始事件的 sequence + 1"（`:49`），即位于全日志尾部。

**[实测]** 在 `testdata/ebs_event_missing_eventlog`（TPM 1.2 格式、`Algs=[SHA1]`）上：

* 无兼容的内部 `verify` 失败，报 `registers failed to replay: [5]`；
* `VerifyAll` 成功，返回 5 条 PCR 5 事件，其中最后两条为合成事件：
  `seq=38 type=EV_PREBOOT_CERT digestLen=20 data="Exit Boot Services Invocation"`、
  `seq=39 type=EV_PREBOOT_CERT digestLen=20 data="Exit Boot Services Returned with Success"`；
* 三个候选中只有 `EBS Invocation + Success` 能重放成功，另两个失败。

**[实测]** 在 `testdata/ubuntu_2104_shielded_vm_no_secure_boot_eventlog`（含真实 EBS 事件）上删去两条真实 EBS 事件后：

* `VerifyAll` 仍成功，返回 105 条事件，而 `Events()`/原始日志只剩 103 条：差额恰为两条合成事件（`PCR=5`、`EV_PREBOOT_CERT`、32 字节 SHA256 digest）；
* 把原始日志最后 313 字节（两条 EBS 记录）物理截断，`ParseEventLog` 与 `VerifyAll` 也均成功，结果同上。

### 2.3 不支持的情形（源码 + 实测）

**[源码]** 以下都不会被兼容分支救回（候选只追加固定 EBS 序列，不重排/删除任何现有事件，且一次只用一个候选）：

* 缺失/改动 PCR 5 上任何**非 EBS** 事件（例如 `EV_EFI_GPT_EVENT`、`EV_SEPARATOR`）——追加的 EBS 无法补偿其 digest。
* 只缺 EBS 中的一条（缺 `Success` 或只缺 `Invocation`）——固定序列要求两条/三条同时缺、且顺序符合候选。
* EBS 事件之后还有 PCR 5 事件（合成事件被追加在日志最末，折叠顺序会错误）。
* 其它 PCR 的任何缺失/改动——没有对应候选，兼容不会介入。
* 一次同时命中多个 PCR 失败时，兼容只修 PCR 5，其余仍失败，整体失败。

**[实测]** 对应结果（ubuntu 夹具，SHA256 合成 PCR 值："删除两条 EBS + 篡改 PCR 7 SHA1 digest"一行见 §3.1）：

| 场景 | `VerifyAll` |
| --- | --- |
| 基线原日志 | 成功 |
| 删除两条 EBS 事件 | 成功（补 2 条推断） |
| 只删 `Success` | 失败 `[5]` |
| 只删 `Invocation` | 失败 `[5]` |
| 删除两条 EBS + 篡改 PCR 5 上 GPT 事件 digest | 失败 `[5]` |
| 删除两条 EBS + 删除 PCR 5 上无关 GPT 事件 | 失败 `[5]` |
| 删除两条 EBS + 篡改 PCR 7 的 SHA256 digest | 失败 `[5 7]` |
| 删除两条 EBS + 篡改 PCR 7 的 SHA1 digest（仍提供全部 bank） | 成功（另一 bank 掩盖；见 §3.1） |

---

## 3. 两种"成功"各自提供什么证据

### 3.1 原始日志重放成功（未触发兼容）

**[源码]** `replayPCR`（`:452-486`）只对日志中真实存在的事件按序执行 `extend`，并把每个事件的匹配 digest 写入返回的 `Event.Digest`。最终折叠值必须等于给定的 PCR 值。配合 `AKPublic.Verify`/`VerifyAll`（`attest/attest.go:396/405`）使 `PCR.QuoteVerified()==true` 后，证据链是：

1. TPM 的 AK 签名背书了 PCR 值（quote 与 nonce）；
2. 日志中**每一条**被返回事件的 digest 都实际参与了到达该 PCR 值的折叠；
3. 对 `Digest` 等于 `H(Data)` 的事件，数据与 digest 自洽；但 `replayPCR` 本身不检查这一点，需要下游解析器（如 `ParseSecurebootState`、`ParseWinEvents` 里的 `digestEquals` 调用，详见 `attest/secureboot.go:118`、`attest/win_events.go:262`）额外把关；
4. 结论：**日志与 TPM 背书的 PCR 值一致**，即日志内容在"折叠顺序 + digest"层面未被篡改。

需要强调的边界（与 `docs/event-log-disclosure.md` 一致）：

* `EventType` 不受 digest 保护，可被改；「日志里存在过这条事件」不等于"该事件类型属实"。
* 对于 digest 并非 `H(data)` 的事件类型，`Data` 不受钉住；反之，即便某事件类型的 digest 本应是 `H(data)`，核心重放也不会替你检查（见 §6.2 O）。
* 重放成功是**一致性**，不是"整份日志完整"的证明；`Verify` 明确不要求每个 PCR 都被解释（`attest/eventlog.go:220-221`）。
* 同时存在多 bank 时，`replayEvents` 的语义是"任一 `(PCR, bank)` 组合成功即该 PCR 通过"（`:512-524`，代码注释亦如此）。`VerifyAll` 的"已解释"map 又**只按 PCR index 记账**（`:254-257`），因此同一 index 下某个 bank 成功即可让其它 bank 的条目也算"被解释"。
* **[实测]** 在 ubuntu 夹具（3 bank：SHA1/SHA256/SHA384）中篡改 PCR 7 某事件的 **SHA1 digest**，并沿用未篡改日志推导出的三个 bank 的 PCR 值：提供全部 bank 时 `VerifyAll` **成功**；仅提供 SHA1 bank 时失败 `[7]`；仅提供 SHA256 bank 时成功。说明一个 bank 的不一致会被另一 bank 的成功掩盖。
* **[实测]** 反过来，`testdata/ebs_event_missing_eventlog`（仅 SHA1 digest）在提供 SHA1+SHA256 两个 PCR 5 值时 `VerifyAll` **成功**，即使 SHA256 bank 完全无法由日志解释（`replayPCR` 在该 bank 因无匹配 digest 失败，但 SHA1 bank 成功；"已解释"按 index 打勾）。
* 返回事件的 `Digest` 长度可反推命中 bank，但 API 未显式报告。

### 3.2 兼容重放成功（触发 workaround）

成功时，被验证的对象不是原始日志，而是"原始日志 + 追加的合成事件"。证据链退化为：

1. 日志中**现存前缀**的 digests 折叠，再加上固定字符串的 `H(data)`，能达到给定的 PCR 5 值；
2. 由于合成 digest 是公开常量、且不依赖任何 TPM 秘密，这一等式**只能**说明"缺的正好可以被一种标准 EBS 序列填上"；
3. 它**不能**说明固件真的记录了 EBS 事件：固件漏记、攻击者删除尾部事件、或日志被自动补全，三者产生完全相同的 PCR 值；
4. 返回列表中的合成事件没有获得任何独立于 PCR 5 值的证据；它们的可信度等于"PCR 5 值本身"的强度，而不是"日志记录过它们"；
5. 合成事件之间没有顺序/真伪的可验证性：候选的匹配只依赖 digest 折叠结果，`inject` 不校验已有同名字符串事件。**[实测]** 在 ubuntu 夹具上仅交换两条真实 EBS 事件的 **`Data` 字符串**（保留原 digest）时 `VerifyAll` 仍成功——因为 `replayPCR` 只使用 digest、不把 `Data` 与 digest 做绑定；而交换 digest 则失败。这进一步说明"日志里出现 EBS 字样"不能作为顺序/成功失败状态的证据。

因此：

| 结果 | 能证明 | 不能证明 |
| --- | --- | --- |
| 原始重放成功 | 日志现存事件与背书 PCR 值一致 | 日志完整（尾部是否被截断）、事件类型真实 |
| 兼容重放成功 | 现存前缀 + 规范化 EBS 序列与背书 PCR 值一致 | 固件确实记录过 EBS；该序列顺序/成功失败状态；EBS 事件出现在日志字节中 |

### 3.3 审阅者如何区分（现状）

**[源码]** 当前返回值中没有任何来源信息：

* `Event` 结构（`attest/eventlog.go:114-134`）只有 `Index/Type/Data/Digest`（`sequence` 不导出），`Digest` 注释称 "verified digest of the event data"；
* `Verify` 兼容成功时 `return events, nil`（`:236-238`），原始 `ReplayError` 连同其中未验证事件的列表一并丢弃；
* `eventlogWorkarounds` 的命中 id、被注入事件、实际命中的 hash bank 均未出现在任何返回值或错误中。

**[源码]** 可用于旁证的间接线索（都不稳健）：

* **原始字节存在性**：若调用者仍持有解析后的 `EventLog`，可将其 `Events(alg)`（`:190-209`，文档明示 insecure/仅调试）与 `Verify` 返回列表按 `(Index,Type,Data)` 比对；合成事件会"多出来"。**[实测]** 上述差异恒为 2 条。
* **`Digest` 是否非空**：`VerifyAll` 失败时返回的 `ReplayError.Events` 中，补入事件带非空 digest、原始事件 digest 为空（`:274` / `:529`）。这是**失败路径**上相对可靠的旁证；成功路径没有对应字段。
* **sequence 位置**：合成事件 sequence 连续尾随原始最后一条；但 `sequence` 未导出，外部不可直接读。
* **类型异常**：合成事件为 `EV_PREBOOT_CERT`，而参考固件的真实 EBS 事件为 `EV_EFI_ACTION`。但按披露文档，`EventType` 可被攻击者任意改写（可把真实 EBS 事件改成 `EV_PREBOOT_CERT`），故类型**不可作为判别依据**。

结论：**只收到 `[]Event` 的第三方审阅者完全无法区分；只有同时持有原始日志字节（或解析对象）并做存在性/计数比对，才能发现补入事件。** 这在"远程验证者只拿到 `PlatformParameters` 的事后结果"或"日志被序列化再转发"的场景下尤其成问题。

---

## 4. 现有输出对证据来源的表达是否充分

评估结论：**不充分**。具体缺口（均可在代码中核实）：

1. **`Event` 无语义来源字段** (`attest/eventlog.go:114-134`)：原始事件、兼容补入事件、以及未来其它合成事件共用同一结构，调用方无法在类型层面区分。
2. **`Digest` 的文档过强** (`:127-130`)：对补入事件，digest 只是"参与了一次含合成前缀的折叠"，并非"日志内容经 TPM 见证的 digest"。`Type` 的注释（`:119-122`）正确声明了不受保护，但未提示"该事件可能根本不在原始日志中"。
3. **成功即吞掉失败上下文** (`:227-240`)：`ReplayError.InvalidPCRs` 未暴露；调用方不知道是否走过兼容路径、用了哪个候选。
4. **`PlatformParameters` 的信任声明未覆盖此路径** (`attest/attest.go:492-501`)：其 bullet 说"`VerifyAll` 无错 ⇒ 事件日志中的 digests 可视为真实"，在 PCR 5 缺少 EBS 时该 bullet 会被兼容路径满足，但结论并不成立（完整性与"固件记录过 EBS"未被证明）。
5. **库内自带的消费者未受影响，反而放大了误用**：`ParseSecurebootState` 只读 PCR 7/2（`attest/secureboot.go:110`）、`ParseWinEvents` 只读 PCR 12/13（`attest/win_events.go:253`），所以这两者不受 PCR 5 补入影响；但任何**用户自写**的 PCR 5/启动交接解析器会把补入事件当成已测量事件。
6. **工具层静默接受**：`attest/attest-tool/attest-tool.go:211` 的自检用 `el.Verify`，兼容成功即 PASS，不打印任何提示。
7. **`VerifyAll` 失败时把补入事件混进 `ReplayError.Events`**：`VerifyAll` 在"其它 PCR 未被解释"时报的 `ReplayError.Events` 直接取自兼容后的 `events`（`:274`），因此其中同时含"原始事件（digest 为空）"与"补入事件（digest 非空）"，依然没有来源标记。**[实测]** 删去两条 EBS 使兼容介入、再额外加入一个未解释的 PCR 10 后，`ReplayError.Events=105`，其中含 `pcr=5 type=EV_PREBOOT_CERT digestLen=32 data="Exit Boot Services Invocation"`。(`Verify` 原始失败的 `ReplayError.Events` 则是全量原始事件、digest 全为空，`:526-530`。)
8. **`EventLog` 无原始事件只读访问器**：`rawEvents` 未导出（`:165`），唯一外部可见的原始列表是 `Events(alg)`，且该方法被明示 insecure/仅调试（`:189`）。这使得"比对原始与验证结果"这一唯一可行的现行审计手段在 API 层面不被鼓励。
9. **文档/注释瑕疵**：`inject3` 注释写 "appends two new events"（实为三条，`attest/eventlog_workarounds.go:25`）；`TODO(jsonp): Allow workarounds to be combined`（`attest/eventlog.go:226`）说明设计上未考虑组合；成功时错误被替换的行为（见 §2.1）未文档化。

---

## 5. 保留合法固件兼容性的审计方案

设计原则：

* **保留**宽松行为：真实世界中大量固件确实不记录 EBS（这正是 workaround 存在的原因），不能把"缺 EBS"直接判为失败；兼容应当继续让 `Verify`/`VerifyAll` 成功。
* **不混淆证据**：把"日志字节中存在"与"库为兼容而推断"作为一等来源信息随结果返回，并让第三方可序列化、可审计。
* 不承诺库能区分"固件漏记"与"攻击者截尾"——这在密码学上不可行（PCR 只承诺最终折叠值），应通过来源标注与策略约束来管理，而不是伪造证据。

### 5.1 API/类型改造建议

1. 为 `Event` 增加来源字段，例如：
   ```go
   type EventSource uint8
   const (
       EventSourceRaw      EventSource = iota // 原始日志字节中存在
       EventSourceInferred                    // 库为兼容重放而补入
   )
   // Event 增加 Source EventSource
   ```
   兼容补入的 `Event.Source = EventSourceInferred`。对内对外行为不变，只增加可见性。
2. 为验证结果增加审计报告（保持 `Verify` 签名不变，新增报告入口，避免破坏现有调用者）：
   ```go
   type VerificationReport struct {
       Events        []Event          // 与 Verify 返回一致，含 Source 标记
       Inferred      []Event          // 仅补入事件，便于单独序列化
       WorkaroundIDs []string         // e.g. "EBS Invocation + Success"
       RawReplayFailedPCRs []int      // 兼容介入前失败的 PCR
       PCRBanksUsed map[int]crypto.Hash // 每个 PCR 实际命中的 bank（补齐 §3.1 的 any-bank 盲点）
   }
   func (e *EventLog) VerifyReport(pcrs []PCR) (*VerificationReport, error)
   func (e *EventLog) VerifyAllReport(pcrs []PCR) (*VerificationReport, error)
   ```
   报告必须在**兼容成功**时仍带 `RawReplayFailedPCRs=[5]`，让审阅者看到"原始重放本来失败"。
3. 提供严格模式以支持高保证策略（不改变默认兼容）：
   ```go
   type VerifyOptions struct{ AllowCompatibilityWorkarounds bool }
   func (e *EventLog) VerifyWithOptions(pcrs []PCR, o VerifyOptions) ([]Event, error)
   ```
   默认 `AllowCompatibilityWorkarounds: true`；需要"只接受日志字节可解释"的审阅者置 false。也可反向提供 `VerifyStrict`/`VerifyAllStrict` 的便捷封装。
4. `ReplayError` 在兼容成功时不应被完全丢弃：至少由报告携带；若维持"成功无错"的调用语义，则把细节放入报告而非吞掉。
5. 修正合成事件构造：显式设置 `typ`（建议 `EV_EFI_ACTION`，与真实固件一致），尽管 `EventType` 不受保护，这样至少让「类型 vs 参考固件」不再是判别线索；并在 `inject` 中显式写入 `Source` 标记（若采用字段方案）。修正 `inject3` 注释与"两步/三步"措辞。
6. 若库将来希望"验证日志里 EBS 字符串与 digest 自洽"，应在备选的严格/报告路径里对 `EV_EFI_ACTION` 类事件做 `digestEquals`；注意这仍然只能证明"digest 与字符串匹配"，不能证明固件确实记录过该事件（§6.2 O）。

### 5.2 文档修订

* `Event.Digest` 注释改为：对 `EventSourceRaw` 表示"参与抵达 PCR 值的折叠的 digest"；对 `EventSourceInferred` 表示"由固定数据推导、由库补入"，不可作为固件记录的证据。
* `Event` 结构顶部说明补入事件的存在及其证据含义。
* `PlatformParameters` bullet（`attest/attest.go:495-501`）追加限定：`VerifyAll` 成功可能包含 PCR 5 的兼容推断；若要声称"日志完整解释了 PCR 5"，须同时确认报告中无 `EBS` workaround 命中或接受推断事件。
* 在 `docs/event-log-disclosure.md` 或新增文档中说明：日志完整性缺失（尾部截断）与固件漏记不可区分，这是 PCR 语义决定的，不应由解析器假装解决。

### 5.3 工具/序列化

* `attest-tool` 自检（`attest/attest-tool/attest-tool.go:206-213`）改用报告 API，并打印：是否启用兼容、候选 id、推断事件数量与 PCR。让运维/审计者在第一时间看到。
* 若调用者把验证结果持久化/转发（例如远程验证服务），建议序列化 `VerificationReport`，至少包含 `WorkaroundIDs` 与 `Inferred` 事件（含 PCR、Type、Data、Digest），使下游无需回读原始字节即可知道"哪些是补的"。
* 远程验证方应把"是否发生兼容"作为策略输入（例如：允许作为互操作性提示，但不作为"固件记录了 EBS"的断言）。

### 5.4 测试

* 新增：兼容成功时返回事件的 `Source=Inferred`，报告含 id 与 `RawReplayFailedPCRs`；原始重放成功时报告为空。
* 新增：仅缺一条 EBS、缺非 EBS PCR 5 事件、EBS 后仍存在 PCR 5 事件等情形必须失败（防止未来把候选放宽）。
* 新增：严格模式下同样夹具返回 `ReplayError`。
* 新增：报告中的 `PCRBanksUsed` 与实际提供的 bank 一致（覆盖 §3.1 的 any-bank 语义）。
* 回归：保持 `TestEBSVerifyWorkaround`（`attest/eventlog_test.go:394`）仍通过——兼容默认行为不变。

### 5.5 对"审阅者"的最低操作建议（在 API 改造落地前）

若只能使用当前 v0 输出，审阅者至少应：

1. 同时保留 `ParseEventLog` 得到的原始对象，与 `Verify`/`VerifyAll` 的返回按 `(Index,Type,Data)` 求差集；任何差额即为库补入（`Events(alg)` 虽标注 insecure，但用于此比对是合适的：它不经重放、不增删事件）。
2. 对 PCR 5 上 `Type=EV_PREBOOT_CERT` 且 `Data` 为 EBS 字符串、且不在原始 `Events()` 中的条目单独标注；但注意类型可伪造，不能只凭类型。
3. 不得把 PCR 5 的 EBS 条目作为"固件曾记录 EBS/成功完成 ExitBootServices"的独立证据；只能视为"与 PCR 5 值相容的一种解释"。

---

## 6. 实际取得的运行结果

### 6.1 环境与方法

* 仓库：`/srv/fb2/mei8085/0593-go-attestation-10-da4021cb`，HEAD `da186e3`（`attest: decode BitLocker unlock SIPA events as little-endian integers (#556)`），工作区未改动源码。
* 工具链：系统默认 `go` 试图下载 go1.26.0 失败（网络不可达）；改用本地 `/srv/fb2/toolchains/bin/go1.26`（go1.26.11）并设 `GOTOOLCHAIN=local`。
* 探针测试为临时文件（`attest/zz_probe*_test.go`），运行后已删除，未提交。
* PCR 值来源：为验证重放/兼容逻辑，探针**自行按日志重放推导 PCR 值**（非真实 TPM quote）；因此本节结果验证的是"日志 ↔ PCR 值"的一致性处理，**不涉及真实 quote 签名或生产固件**。
* 全量测试：`GOTOOLCHAIN=local /srv/fb2/toolchains/bin/go1.26 test ./...` → 所有包 `ok`（`attest` 6.640s，`attest/attest-tool/internal/eventlog`、`attest/internal`、`attributecert`、`tpmsim`、`x509` 均通过）。

### 6.2 关键实测结果

| 编号 | 输入/操作 | 结果 |
| --- | --- | --- |
| A | ubuntu 夹具原样 + 合成 PCR | `VerifyAll` 成功；返回 105 事件；真实 EBS 为 `EV_EFI_ACTION`，SHA256 digest = `H(data)` |
| B | 内存删除两条真实 EBS 事件 | `VerifyAll` 成功；返回 105 事件 vs `Events()` 103；差额 2 条：`PCR=5, EV_PREBOOT_CERT, 32B digest`，即推断事件 |
| C | 物理截断最后 313 字节（两条 EBS 记录） | 解析成功；`VerifyAll` 成功；同上差额 2 |
| D | 只删 `Success` | 失败 `[5]` |
| E | 只删 `Invocation` | 失败 `[5]` |
| F | 删两条 EBS + 篡改 PCR 5 的 GPT digest | 失败 `[5]` |
| G | 删两条 EBS + 删 PCR 5 的 GPT 事件 | 失败 `[5]` |
| H | `testdata/ebs_event_missing_eventlog`（TPM1.2，Algs=SHA1） | 内部 verify 失败 `[5]`；`VerifyAll(pcr5 SHA1+SHA256)` 成功，返回 5 条 PCR5 事件，末两条为合成（`seq=38/39, EV_PREBOOT_CERT, 20B`）；三候选中仅 `EBS Invocation + Success` 成功 |
| I | 同上夹具 + 仅提供 SHA256 bank 的 PCR 5（日志只有 SHA1 digest） | 失败 `[5]`（该 bank 无 digest 可重放） |
| J | 同 H + 仅提供 SHA1 bank | 成功（任一 bank 成功即可，见 §3.1） |
| K | ubuntu 夹具：篡改 PCR 7 某事件的 SHA1 digest（SHA256 digest 保留），全部 bank 的 PCR 值沿用未篡改日志推导值 | 提供全部 3 bank → 成功；仅提供 SHA1 → 失败 `[7]`；仅提供 SHA256 → 成功；仅提供 SHA384 → 成功（任一 bank 成功掩盖另一 bank 不一致） |
| L | `ebs_event_missing_eventlog`（仅 SHA1 digest）同时提供 SHA1 与 SHA256 的 PCR 5 值 | 成功（SHA256 bank 无法由日志解释也通过 `VerifyAll` 的"已解释"检查，因为该检查按 PCR index 记账） |
| M | 在 B 的基础上额外加入一个未解释的 PCR 10 值 | `VerifyAll` 失败，`ReplayError.InvalidPCRs=[10]`；`ReplayError.Events=105` 且含带非空 digest 的合成 EBS 事件（`:274`） |
| N | 在 B 的基础上，于日志尾部追加一个非 EBS 的 PCR 5 事件（digest 自洽） | 失败 `[5]`（合成序列被追加到更后面，折叠顺序不再成立） |
| O | ubuntu 夹具：交换两条真实 EBS 事件的 `Data` 字符串（digest 不动） | `VerifyAll` **成功**（`replayPCR` 只用 digest，不与 `Data` 绑定；EBS 顺序/内容不受保护） |
| P | ubuntu 夹具：交换两条真实 EBS 事件的 SHA256 digest | 失败 `[5]`（折叠顺序改变） |

固定字符串哈希（用于核对合成 digest；实测与本仓库 `inject` 计算结果一致）：

| 数据 | SHA-1 | SHA-256 |
| --- | --- | --- |
| `Exit Boot Services Invocation` | `443a6b7b82b7af564f2e393cd9d5a388b7fa4a98` | `d8043d6b7b85ad358eb3b6ae6a873ab7ef23a26352c5dc4faa5aeedacf5eb41b` |
| `Exit Boot Services Returned with Success` | `475545ddc978d7bfd036facc7e2e987f48189f0d` | `b54f7542cbd872a81a9d9dea839b2b8d747c7ebd5ea6615c40f42f44a6dbeba0` |
| `Exit Boot Services Returned with Failure` | `b14c5fbdc7cd971636a0e54fec1a56d6da849512` | `23ddecbc32ea9e91ffc984b55d9fb34b24f61fd6d95d5d33dd95e824415fdd4f` |

（ubuntu 夹具中真实 EBS 事件的 SHA256 digest 与上表一致，说明真实固件对 EBS 字符串确实使用普通 `H(data)`。）

### 6.3 运行结果的适用边界

* 以上均为仓库自带测试数据的本地重放，PCR 值由探针推导，**没有**真实 TPM、AK、quote、EK 证书参与；因此不能作为"某设备固件行为"的证据，只能作为代码逻辑行为的证据。
* 测试数据中的 `ubuntu_2104...`、`coreos_36...`、`option_rom...` 含真实 EBS 事件（字符串检索确认）；`ebs_event_missing_eventlog` 为 TPM 1.2 格式且不含 EBS 字符串，与 `TestEBSVerifyWorkaround` 的用途一致。

---

## 7. 源码可证事实 vs 实际运行结果

| 结论 | 依据类型 |
| --- | --- |
| 兼容分支仅对 PCR 5、仅在 PCR 5 重放失败时、且一次一个候选 | **[源码]** `eventlog.go:227-240`、`eventlog_workarounds.go:70-92` |
| 补入事件为固定字符串、`H(data)` digest、类型 `EV_PREBOOT_CERT`、尾部追加 | **[源码]** `eventlog_workarounds.go:45-62`、`eventlog.go:62` |
| 成功时丢弃 `ReplayError`、无来源标记 | **[源码]** `eventlog.go:223-242`、`114-134`；`VerifyAll` 失败路径把补入事件混进 `ReplayError.Events`（`:274`），**[实测]** 探针 M |
| 兼容分支覆盖 `Verify`/`VerifyAll` 两者；`VerifyAll` 的解释性检查作用于补入后事件 | **[源码]** `eventlog.go:249-277` |
| 兼容只在克隆上追加，调用者的 `EventLog` 不被改写 | **[源码]** `eventlog.go:169-182`、`232-235`；**[实测]** 探针 §2.1 末条 |
| any-bank 语义：任一 `(PCR, bank)` 成功即该 PCR 通过；`VerifyAll` 的"已解释"按 index 记账 | **[源码]** `eventlog.go:512-524`、`254-257`；**[实测]** 探针 K/L |
| `ParseSecurebootState`/`ParseWinEvents` 不读 PCR 5，故不受补入影响 | **[源码]** `secureboot.go:110`、`win_events.go:253` |
| 工具自检静默接受兼容成功 | **[源码]** `attest-tool.go:206-213` |
| 特定夹具上"删两条 EBS 仍 `VerifyAll` 成功且多出 2 条事件" | **[实测]** §6.2 B/C/H |
| 只缺一条 EBS / 改非 EBS PCR 5 事件 / EBS 后仍有 PCR 5 事件时失败 | **[实测]** §6.2 D/E/F/G/N |
| 交换真实 EBS 的 `Data` 字符串不破坏重放；交换 digest 破坏重放 | **[实测]** §6.2 O/P |
| 截断日志字节与固件漏记在 PCR 语义上不可区分 | **[源码+推理]** PCR 仅承诺折叠终值；`replayPCR` 只比较终值（`eventlog.go:482-484`） |
| 本仓库测试全部通过 | **[实测]** §6.1 |

---

## 8. 关键位置索引

* 兼容触发与候选打表：`attest/eventlog.go:222-243`、`attest/eventlog_workarounds.go:70-92`
* 合成事件构造：`attest/eventlog_workarounds.go:25-62`
* 重放核心：`attest/eventlog.go:383-406`（extend）、`452-486`（replayPCR）、`493-545`（replayEvents）
* 返回事件结构：`attest/eventlog.go:114-134`、`190-209`（`Events`，文档标注 insecure）
* 信任声明：`attest/attest.go:492-501`
* 工具自检：`attest/attest-tool/attest-tool.go:206-213`
* 回归测试：`attest/eventlog_test.go:394-426`（`TestEBSVerifyWorkaround`）
