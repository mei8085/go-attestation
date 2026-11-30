# AK 激活挑战的信任边界分析

分析对象：`attest/activation.go`（AK 参数检查与挑战生成）、`attest/certification.go`（应用密钥证明验签与挑战生成）、`attest/ek_challenge.go`（EK 解密挑战流程）、`attest/challenge.go`（TPM 1.2 遗留格式）、`attest/wrapped_tpm20.go`（设备端激活执行）。

核心问题：远程证明服务在生成 AK 激活挑战**之前**，创建证据（creation evidence）已经能支持哪些结论，哪些信任必须等到激活往返完成之后才能成立。

## 1. AK 参数检查：算法参数与对象属性如何共同约束可用 AK

### 1.1 检查的实际内容

`ActivationParameters.CheckAKParameters()`（activation.go:76）在生成挑战前执行，分四层：

**结构层**（activation.go:77-95）：解码 `Public`（TPMT_PUBLIC）、`CreateData`（TPMS_CREATION_DATA）、`CreateAttestation`（TPMS_ATTEST），并要求证明类型为 `TagAttestCreation`。签名长度 < 8 字节直接拒绝。这一层只证明"数据可解析、类型自洽"。

**算法强度层**（`checkAKPublic`，activation.go:147-174）：

| 维度 | RSA AK | ECC AK |
|---|---|---|
| 类型 | `AlgRSA` | `AlgECC` |
| 尺寸 | `KeyBits >= 2048`（`minRSABits`） | X、Y 坐标各 `>= 256` 位（`minECCBits`，按字节长度估算） |
| 曲线 | 不适用 | 必须在 `secureCurves` 白名单内：NIST P-256/P-384/P-521、BN P-256/P-638（certification.go:34-40） |
| 签名方案 | 验签时强制 `AlgRSASSA`（activation.go:189） | 验签时强制 `AlgECDSA`（activation.go:229） |

**对象属性层**（activation.go:167-172），四个属性缺一不可：

- `FixedTPM`：密钥不可导出，私钥不离开本 TPM；
- `Restricted` + `Sign`：受限签名密钥，只能签 TPM 自己生成的结构（这是后续"TPM 来源"推断的逻辑支点）；
- `FixedParent`：不可复制到其他父密钥；
- `SensitiveDataOrigin`：敏感数据由 TPM 内部生成，而非外部导入。

**创建证明验签层**（activation.go:101-136）：

1. 用 AK 声明的 NameAlg 对 `CreateData` 求哈希，与证明中的 `OpaqueDigest` 比对——绑定"证明指向这份创建数据"；
2. `Magic == 0xff544347`（TPM_GENERATED）——声称该结构由 TPM 生成；
3. `AttestedCreationInfo.Name.MatchesPublic(pub)`——绑定"证明指向这个公钥"；
4. 用 AK 自己的公钥验签 `CreateAttestation`：RSA 走 `rsa.VerifyPKCS1v15`，ECC 走 `ecdsa.Verify`，哈希算法取自 AK 公开区声明的签名方案。

### 1.2 三种结论必须分开

上述检查全部通过，也只能得出强度递减、且部分**有条件**的三种结论：

**结论 A：创建声明的内部一致性与自签真实性（无条件成立）。**
签名在数学上确实由持有该 AK 私钥的实体产生，证明、创建数据、公钥三者互相绑定。攻击者无法拿别人的创建数据嫁接到自己的公钥上。但仅此而已——整个证据包可以是软件伪造的：私钥可以在 TPM 之外生成，Magic 只是四个字节，属性只是自报数据。

**结论 B：密钥适合证明用途（属性已声明且格式合规，但真实性依赖结论 C）。**
`checkAKPublic` 验证的是公开区里**声明的**属性。把"声明"升级为"事实"依赖一条间接推理：只有在激活完成（结论 C 成立）后，才确知该 AK 是某真实 TPM 上的受限密钥；而受限密钥只能签 TPM 生成的结构，因此那份带 TPM_GENERATED magic 的创建证明只能由 TPM 产出，其中声明的属性才可信。在激活完成前，结论 B 只是"该密钥**自称**适合证明用途"。

**结论 C：AK 与 EK 共属同一设备（挑战生成时完全不成立）。**
`Generate()`（activation.go:280）所做的只是把 32 字节随机秘密用 `credactivation.Generate` 加密到 EK 公钥、并以 AK Name 为绑定标签（activation.go:315）。这是一个**单向投递**动作：服务方此刻对设备一无所知。只有当设备调用 `ActivateCredential`（wrapped_tpm20.go:767，最终落到 `TPM2_ActivateCredential`）解出秘密并回传、且服务方用 `subtle.ConstantTimeCompare` 比对一致时，才证明同一 TPM 同时持有该 EK 私钥和该 AK——结论 C 此刻才成立，并回溯性地激活结论 B。

**因此：挑战生成成功 ≠ 设备认证；尚未收到设备应答的挑战不具有任何认证含义。** 它既可能是合法设备尚未响应，也可能是 EK 不属于任何真实设备、设备离线、或证据包纯属伪造。服务方状态机必须把"已发挑战"与"激活完成"作为两个不可混淆的状态。

### 1.3 新旧两条激活路径的等价物

`ek_challenge.go` 提供了另一条路径（不依赖 AK 自签创建证明）：`GenerateEkChallenge` 生成临时受限 HMAC 密钥并 duplicate 到 EK 下；设备端 `CertifyWithDecryptionEk` 导入后用该 HMAC 密钥对 AK 做 `TPM2_Certify`；服务方 `VerifySolvedDecryptionEkChallenge`（ek_challenge.go:213）校验：AK 公开区过 `checkAKPublicArea`（复用同一 `checkAKPublic`）、HMAC 与留存的挑战密钥匹配、attest 结构 magic/type 正确、被证明 Name 与 AK Name 一致。这条路径把结论 B、C 合并到一次往返中完成，但**同样**只有在 `VerifySolvedDecryptionEkChallenge` 返回 nil 时才成立——`GenerateEkChallenge` 返回成功同样不代表任何设备侧事实。

## 2. EK 类型与 AK 参数的兼容范围

### 2.1 挑战生成层：EK 与 AK 算法互相正交

`credactivation.Generate`（go-tpm v0.9.8）按 EK 公钥类型分派：RSA EK 走 RSAES-OAEP（label "IDENTITY"），ECDSA/ECDH EK 走一次性 ECDH。AK 的类型只影响 Name 摘要与验签分支，与 EK 类型**不耦合**。因此四种组合（RSA/ECC AK × RSA/ECC EK）在服务方均可生成挑战。

### 2.2 各路径的实际兼容矩阵

| 路径 | RSA EK | ECC EK（NIST P-256/384/521） | 备注 |
|---|---|---|---|
| `ActivationParameters.Generate` + `ActivateCredentialWithEK` | ✅ | ✅ | 模拟测试覆盖全部四种 EK（见 §3） |
| `ActivationParameters.Generate` + `ActivateCredential()`（无 EK 参数） | ✅ | ❌ | 客户端默认解析到 RSA EK 持久句柄 `tcg.EKKeyRSA2048Handle`（wrapped_tpm20.go:180-197）；测试注释明确"ActivateCredential() only supports RSA EKs"（attest_simulated_test.go:289） |
| `GenerateEkChallenge` / `VerifySolvedDecryptionEkChallenge` | ✅ | ✅（仅 NIST 三曲线） | `ecdsaPublicKeyToTPMSECCPoint` 显式拒绝 P-224 及其他曲线（ek_challenge.go:166-184） |
| TPM 1.2 遗留路径（challenge.go `makeActivationBlob`） | ✅（SHA-1 + XOR 方案） | ❌ | 弱构造，仅限遗留设备 |

AK 侧两个值得注意的不对称：

- **AK 曲线白名单比 EK 宽**：`secureCurves` 接受 BN P-256/P-638 的 AK，但 EK 挑战流程的 EK 只接受 NIST 曲线。BN 曲线 AK + 任意 EK 在 legacy 流程可用，在新流程中 EK 侧不支持 BN 曲线。
- **签名方案保守**：RSA AK 强制 RSASSA（拒绝 RSAPSS），ECC AK 强制 ECDSA。RSAPSS 本身安全，此限制是互操作性取舍，接入方若签发 PSS 方案的 AK 会被拒绝，属于预期行为而非缺陷。

### 2.3 不会提前授信的错误处理与接入建议

代码现状（fail-closed，应予保持）：

- `Generate()` 先跑 `CheckAKParameters()`，任何一层失败即返回，不产出挑战（activation.go:281-283）；EK 为 nil 在参数检查之后单独报错（activation.go:285-287）。
- 签名算法与公钥类型不匹配（如 RSA 公钥配 ECC 签名 blob）返回错误而非 panic——这是 BUG=511889618 的回归修复，由 `TestActivationRejectsSignatureAlgorithmMismatch` 守护。
- 错误信息区分失败原因（密钥太小 / 曲线不安全 / 属性不符 / 验签失败），便于运维定位，但**服务方不应把不同错误映射为不同信任等级**——所有失败都只有一个含义：不生成挑战。

接入建议：

1. **状态机分离**：至少区分 `EVIDENCE_ACCEPTED`（结论 A）、`CHALLENGE_ISSUED`（无任何新结论）、`ACTIVATED`（结论 B、C 成立）三态；只有 `ACTIVATED` 之后才可采信该 AK 后续的 quote/certify。挑战应设超时，超时未应答回到初始态，且超时不携带"设备不存在"以外的任何推断。
2. **EK 真实性是调用方责任**：`ActivationParameters.EK` 的注释（activation.go:54-57）明确说明库不验证 EK 证书链。服务方必须在生成挑战前自行验证 EK 证书链到制造商 CA（或 Intel EK 证书 URL），否则结论 C 只证明"AK 与某把自报 EK 共属"，不证明设备身份。
3. **秘密比对用常数时间**：两个 `Generate` 的注释均要求调用方用 `subtle.ConstantTimeCompare` 比对回传秘密；`VerifySolvedDecryptionEkChallenge` 内部已用 `subtle.ConstantTimeCompare` 比对 HMAC 与 Name（ek_challenge.go:278, 297）。
4. **ECC EK 设备必须走 `ActivateCredentialWithEK` 或新 EK 挑战流程**；不要在仅支持 RSA EK 默认句柄的 `ActivateCredential()` 上假设 ECC EK 可用。
5. **客户端句柄回退的隐患**：`getEndorsementKeyHandle` 在 `ek.handle == 0` 时假定 RSA EK 句柄（wrapped_tpm20.go:190-193），句柄不存在时会尝试按模板**新建** EK。接入方应显式传递 EK 句柄（来自 `TPM.EKs()`），避免在 ECC EK 设备上静默落到 RSA 句柄或触发 EK 重建。
6. **绑定会话上下文**：32 字节激活秘密本身不携带会话/时间信息，服务方应把挑战与具体会话、时限、设备标识在自身状态里绑定，防止挑战被跨会话重放。

## 3. 运行证据与缺口

### 3.1 已验证的运行证据（本仓库测试，Go 1.26.11 本地工具链执行，全部通过）

- `TestActivation` / `TestECCActivation`：分别用真实 Infineon TPM（RSA AK）与 Google vTPM（ECC P-256 AK）采集的固定证据包，端到端通过 `Generate()`。
- `TestSimActivateCredential`：模拟 TPM 上覆盖 RSA-2048 EK（含无 EK 参数路径）、ECC P-256/P-384/P-521 EK、RSA+ECC 双 EK 并存，挑战-激活-秘密比对全链路通过。
- `TestSimCertifyWithDecryptionEk`：EK 挑战新流程在 RSA / P-256 / P-384 / P-521 四种 EK 下全链路通过。
- 负向用例：`TestECCActivationRejectsInsecureCurve`（P-224 被拒）、`TestCheckAKPublic`（9 个子用例覆盖尺寸、曲线、四个属性位、受限解密密钥）、`TestActivationRejectsSignatureAlgorithmMismatch`（算法混淆不 panic）、`TestSimVerifySolvedDecryptionEkChallengeRejectsNonAKs`（非受限签名密钥被拒）、`TestGenerateEkChallenge`（P-224、不在曲线上的点、nil 密钥等均被拒）。

### 3.2 缺口与残余风险

1. **NameAlg / 方案哈希强度未设下限**：验签哈希取自 AK 自报的签名方案（activation.go:194, 241），`NameAlg` 同理。声明 SHA-1 的 AK 不会被拒绝，弱哈希下的伪造抗性依赖结论 C 成立后的间接推理，而非直接强度保证。
2. **ECC 尺寸检查按坐标字节长度估算**（activation.go:157-162），不是对实际安全强度的度量；`secureCurves` 注释亦自述"selection is based on the key size only"。
3. **EK 证书链验证完全缺位于库内**：`Generate` 与 `GenerateEkChallenge` 都接受裸 `crypto.PublicKey`，不检查 `EK.Certificate`。服务方若跳过 §2.3 第 2 条，整个激活只证明"某 TPM 持有某把自报 EK"。
4. **测试覆盖的空白**：`TestSimActivateCredential` 的 RSA+ECC 双 EK 用例只测 `WithEK` 路径；ECC EK 上误用 `ActivateCredential()` 的失败模式无测试守护；TPM 1.2 `makeActivationBlob` 路径仅有构造测试（`TestMakeActivationBlob`），无端到端激活测试。
5. **挑战无新鲜度/用途绑定**：秘密生成（activation.go:289-295）不含时间戳或会话标识，防重放完全依赖服务方自身状态管理（§2.3 第 6 条）。
6. **`VerifySolvedDecryptionEkChallenge` 不校验 `QualifiedName` 的语义**：仅做"QualifiedName 不等于 Name"的偏执性检查（ek_challenge.go:301-306），父层级信息不可验证——这是注释中自认的局限。

## 4. 总结

创建证据在挑战生成前只能支持结论 A（自签一致性）；结论 B（密钥适合证明）是条件命题，其条件与结论 C（AK 与 EK 共属设备）同为一次成功的激活往返。代码在参数检查与挑战生成上是 fail-closed 的，四种 EK/AK 组合均有模拟测试证据；真正的信任缺口在库外——EK 证书链验证、挑战状态机、秘密常数时间比对、会话绑定，这四项是接入方必须自行落实、且任何一项缺失都会使"已激活"名不副实的环节。
