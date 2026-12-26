# AGENTS.md

面向后续 AI / 开发者的项目速览。开始工作前请先读本文件与 `doc/DESIGN.md`。

## 项目是什么

本仓库是 GB 智能家居互联互通（第 1 部分：局域网接入要求）协议的 Swift 共享库，供独立 App 仓库依赖：

- `gb-device-simulator-for-mac`：设备模拟器，只依赖 `GBDeviceCoreKit`。
- `gb-device-inspector-for-mac`：macOS 设备调试器/控制器，依赖 `GBDeviceCoreKit` 与 `GBInspectorKit`。
- `gb-device-inspector-for-iphone`：iPhone 设备调试器/控制器，扫码添加设备，依赖 `GBDeviceCoreKit` 与 `GBInspectorKit`。

本仓库只包含协议栈、物模型、配网二维码格式与控制器协议引擎，不包含 SwiftUI/AppKit/UIKit App 代码。

## 硬性约束

1. **纯 Swift**。不引入 Java 子进程、xiot-core 运行时或第三方 Swift 依赖。允许使用系统框架：Foundation / CryptoKit / CommonCrypto / dnssd / Network（库代码不依赖 SwiftUI / AppKit / UIKit / CoreBluetooth；CoreBluetooth 只在 iPhone App 层使用，协议帧通过 `GBInspectorClient.connectBLE` / `handleBLEFrame` 注入）。
2. **协议实现只有一份**。设备端与控制器共用 `GBCodec` / `GBCrypto` / `GBModel` / `GBTransport` / `GBStack`；配网二维码格式由 `GBPairing` 的 `GBDeviceQRCode` 统一编解码；`GBDeviceCoreKit` 用 `@_exported import` 聚合它们。控制器特有逻辑（状态机、DNS-SD 浏览、远端模型解析、日志条目）放在 `GBInspectorKit`。
3. **不要为每个产品手写设备类**。设备来自 `Sources/GBModel/Resources/templates/*.json` 与 `products/*.json`；新增产品 = 新增 JSON。
4. **设计与代码对齐 xiot-core 思路**：产品规范（`GBSpecification` / `gb-spec.json`）→ 产品模板（`GBDeviceTemplate`）→ 产品定义（`GBProductDefinition`）→ 运行时设备实例（`GBDeviceInstance` / `GBService` / `GBProperty`），约束与访问控制（`GBAccess` / `GBPropertyConstraint`）与数值缩放（`scale` 系数）统一校验。
5. **规格以 Part 1 Markdown 为准**：`/Users/ouyang/works/gb-t-46456/gb-docs/gb-iot/智能家居互联互通_第1部分_局域网接入要求_12221500_清稿.md`。第 1 部分与第 2 部分操作码/mDNS 键不一致时以第 1 部分为准。**不要读取 `gb-iot/doc/` 里的 docx（用户明确要求）；只有用户明确核对原件时才动它**。
6. 语言模式：Swift 5（`swiftLanguageModes: [.v5]`），最低 macOS 14 / iOS 17；库代码不得依赖 AppKit / UIKit / SwiftUI。
7. 物模型 URN 命名空间固定为 `gb-t-46456`，不要再写回 `gb-spec`。
8. 改动实现必须同步文档：`doc/DESIGN.md`、`doc/PAIRING_QR.md`（二维码格式）、本文件、`README.md`（如涉及）。
10. **配网二维码格式属于共享契约**：模拟器展示二维码与 iPhone 扫描二维码必须通过 `GBDeviceQRCode.encodedString()` / `GBDeviceQRCode.parse(_:)`，不要在 App 内重复解析；修改格式需保持 `parse(_:)` 对旧格式向后兼容并同步文档与测试。
9. **所有 shell 命令使用绝对路径或先 `cd` 到本仓库目录**，避免 cwd 漂移写错文件。

## 模块速查

```
Sources/GBCodec/        ByteCoding、GBTLV、GBValue、CBOR、GBManualPasscode（E.1.7）
Sources/GBCrypto/       P256、AESCCM、KDF、GBPAKE、GBCredentials（Resources/test_credentials.json）
Sources/GBModel/        GBSpecification、GBDeviceTemplate、GBDeviceInstance、GBModelEncoder、
                        LocalizedText、GBAccess；Resources/{templates,products,gb-spec.json}
Sources/GBTransport/    GBTransportFrame、GBReliableTransport、GBUDPTransport、GBSessionCodec、
                        GBMDNSAdvertisement、GBMDNSAdvertiser；GBPeer 支持 IP 与 BLE/非 IP 承载
Sources/GBStack/        GBProtocol、GBStackEvent、GBACL、GBDeviceConfiguration、GBDeviceServer
                        （+Association / +Session / +ACL / +ProductInfo / +Business）、
                        GBNetConfig（0x4F/0x50/0x51 TLV 编解码）、
                        GBDeviceServer+BLE（BLE 帧入口/断开）、GBDeviceServer+NetConfig（配网回调/结果上报）
Sources/GBPairing/      GBDeviceQRCode 配网二维码（附录 E.1 表 E.1 + base64url + m 厂商扩展，
                        兼容旧版 gb://?... 与 gb-t-46456://add?v=1|2）编解码与校验；
                        GBBLEAdvertisement 是 §8.1.2.1 表 8-1-7 BLE 广播解析/构造（服务 FFF0，特征 FFF1/FFF2）
Sources/GBDeviceCoreKit/ 聚合 library product（@_exported 全部共享模块）
Sources/GBInspectorKit/
  GBInspectorClient.swift     控制器状态机：connect / 产品信息 / 关联 / 会话 / 模型 / 业务 / ACL / 心跳 / 断开
  GBMDNSBrowser.swift         DNSServiceBrowse + DNSServiceResolve（_ISp._udp / _ISo._udp）+ getaddrinfo
  GBRemoteModelParser.swift   CBOR 本地模型 → GBRemoteModel / GBRemoteService / Property / Action / Event
  InspectorModels.swift       协议名、结果结构、GBBusinessValue TLV 解析/编码、InspectorError
  InspectorLog.swift          InspectorLogEntry / InspectorLogger 环形缓冲 / InspectorHex
Tests/                        GBCodecTests、GBCryptoTests、GBTransportTests、GBStackTests、GBPairingTests、GBInspectorKitTests
```

## 协议实现要点（设备端 / 共享栈，避免踩坑）

- 协议分层：传输帧 `GBTransportFrame` → 安全会话层（明文/加密）→ 业务层 `OpCode(1) | Data`。多字节整数除注明外均为小端。
- 传输层同步握手（Part 1 §7.1.2.3.1）：SyncRequest 无选项；SyncResponse 返回响应方 4 字节随机数 `syncNonce` 与参数；**SyncConfirm 必须回显 SyncResponse 里的随机数**（不是发起方自己生成的 nonce），响应方校验一致后才进入已同步状态。
- `GBReliableTransport` 默认 MSS 1400、窗口 4、接收缓冲 8192、最大消息 65535；`sendReliable` 要求 `isSynced`（快照中 `snapshot.isSynced`）。
- 安全会话帧：`SessionFlag` bit0 加密、bit1 SrcDID、bit2 Group、bit3 DstDID，Group=1 且 DstDID=0 非法，保留位 4-7 为 0。加密帧为 `SessionFlag | SessionID(2 LE) | 混淆后的 MsgHeader | 密文+MIC(8)`；混淆密钥 `HKDF(SK, "obfuscation", 16)`，混淆块密钥 = 密文+MIC 前 15 字节补零作 IV。
- Nonce = `Direction(1) || SessionFlag(1) || SessionID(对端,2 LE) || MsgID(4 LE) || 0x00[4]`；AAD = `[SrcDID] || [DstDID]`。先校验 MIC 再判重放（`msgID > rx_msg_id`）。
- DID 标志：单播请求可带 SrcDID/DstDID；响应交换并镜像标志；设备主动上报/心跳复用最近 DID 上下文。
- 会话建立：M1 `0x46` 54 字节（`0 | LTK_ID4 | C_PubKey33 | C_PubKey_HMAC16`，HMAC 为对 `C_PubKey` 的 HMAC-SHA256 的后 16 字节）；M2 `0x47` 成功 `0 | D_PubKey33 | D_Finished26`；D_Finished 明文 18 字节（HMAC16 + D_SessionID2），TK nonce `0x44||0x00[11]`；M3 `0x48` C_Finished 30 字节，**明文 22 字节**（HMAC16 + C_SessionID2 + UTC4 LE），TK nonce `0x43||0x00[11]`。曾因服务端误写 24 字节导致会话无法建立，单测已覆盖。
- 配置关联：窗口 OOB 3-30 分钟默认 10 分钟；NoOOB（能力低 6 位全 0）≤10 分钟；窗口关闭后停止未关联 mDNS 广播。PBKDFParamReq 35 字节，上下文 = `SHA256("<GB IISH PAKE V1>" || 请求载荷 || 完整响应载荷含错误码)`。PasscodeSource 决定 salt/iter：静态用配置 salt/iter；动态每次新 16 字节 salt、iter=1；NoOOB 固定 salt `"GB-IISH-NOOOB-V1"`、iter=1000、固定口令 `"GB IISH PAKE NO-OOB V1"`。
- BLE 配网（Part 1 §7.1.5 / §8.1.2.1 / §8.10）：GATT 服务 `0xFFF0`，特征 `0xFFF1`（Read+Notify，设备→控制器）与 `0xFFF2`（Write Without Response+Write，控制器→设备）；每条 ATT 写/通知承载一个完整传输帧（Group_Flag=0）。应用层 MSS = `max(23, ATT_MTU) - 7`（`GBStackConstants.bleMSS(forAttMTU:)`）。广播 AD0 Flags `02 01 06`，AD1 `0x16` 服务数据（UUID FFF0 LE、Version 1B、DID 11B、BrandID 1B、CategoryID 2B、DescriptionCode 3B、Capability 2B LE，能力位 10 置位时为 4 字符 ProductInfoQueryID，否则 0-4 字符 ExtendData；总长 27...31B）。已关联时能力位 11（`notConfigurable`）由设备置位。BLE（非 IP 承载）会话建立后加密帧使用 **4 字节 MIC**（`GBSessionCodec.nonIPMICLength`），关联与会话建立帧仍为 8 字节 MIC。
- NetConfig（§8.10）：`0x4F NetConfigReq`（TLV8：SSID 0x01 必填 1-32B、Password 0x02 必填 8-64B、Country 0x03 可选 2 大写字母、BSSID 0x04 可选 6B、Channel 0x05 可选 u16 LE、VendorData 0x0F 可选，未知 tag 忽略；截断/必填缺失或重复报错）→ `0x50 NetConfigResp`（`[retCode, statusReport]` 2 字节；仅 retCode=0 且设备 `netconfigStatusReport=true` 时 StatusReport=1）→ 当 StatusReport=1 设备在最近活跃的加密非 IP 会话上报 `0x51 NetConfigResult`（1 字节 StatusCode，控制器最多等 5 分钟）。IP 承载/权限不足/格式错误/未注册回调返回 RetCode 11。设备侧通过 `setNetConfigHandler` 接收请求，异步结果用 `reportNetConfigResult(_:)` 上报。
- 配网二维码（附录 E.1）：`GBDeviceQRCode` 编码输出 `gb=<base64url(表 E.1 载荷)>&m=<v1. 厂商扩展>`；表 E.1 含 3B 头部（MSB 优先 Version/Capability/RFU）、VendorID 3B、BrandID 1B、PIQ、DescriptionCode 3B、11B E.1.7 静态口令、可选 Manu、2B 小端 CRC16/IH。能力位 2（`0x0004`）与 5（`0x0020`）必须同时置位，口令来源为 `0x03 scanProductQR`，No-OOB 禁止携带。`m` 的 `v1.` 扩展承载 DID 后 8B + 地址类型/长度/地址 + 大端端口。旧格式解析兼容但编码统一输出 E.1。细节与实现假设见 `doc/PAIRING_QR.md`。
- PAKE：`GBPAKE.kae` 32 字节 = Ka||Ke；`keyDerivationMaterial(ke:)` 内部取 IKM 前缀 16 字节，所以调用方传 `Data(kae.suffix(16))`。AttestReq 25 字节（I2RKey、nonce `0x41||0x00[11]`、明文 `Nonce16 | CertChainFlag1`，MIC8）。ProvisionConfig 用 Provision 密钥（`HKDF(ikm: kae.suffix(16), salt: kae(full32), info:"provision", 32)` → LTK 前 16、SK 后 16），nonce `0x43||0x00[11]`，TLV8：0x00 DID(11)、0x01 UTC(4 LE)、0x02 UnitID(11)、0x03 UnitName(≤16 UTF-8)；ProvisionResult nonce `0x44||0x00[11]`，成功 `0 | Enc(LTK_ID4)` 共 13 字节。LTK_ID = `SHA256(LTK)` 前 4 字节。
- ACL：记录含 `cfgLTKID、ltkID、ltk、perm、ctrID、unitID、unitName`；权限 1 读、2 控制、3 全部。AssocQuery/AssocDelete 仅 ALL 权限；无权限时 Query 返回 NUM=0、Delete 逐条返回 RetCode=1 不删除。删除最后一条记录在回复/通知后执行恢复出厂设置（清会话、ACL、默认值、时间同步，并重开配置关联窗口）。
- 业务层 TLV：业务 tag 2 字节 `CID<<8 | PID/AID/EID`（CID 高字节在前），嵌套 tag 1 字节 PID；变长长度 1 字节 <0x80，2 字节 `110xxxxx 10xxxxxx`，3 字节 `1110xxxx 10xxxxxx 10xxxxxx`（2048 编码为 `E0 A0 80`）。响应失败项 `[tag2][0x00][feedback u16 LE]`，成功项 `[tag2][varLen][value]`。定时写/调用校验顺序：14 时间未同步 → 12 Validtime 过期 → 13 不支持定时。
- 属性读写/调用/上报/事件操作码：0x58/0x59、0x5A/0x5B、0x5C、0x5D/0x5E、0x5F、0x60、0x61；不支持的操作码回 `0xFF | opcode`。
- 产品信息 0x0D/0x0E 允许明文；加密访问要求读权限否则 RetCode 15。本地模型查询 0x0F/0x10 请求 `JobID u32 LE | Offset u32 LE`，首段响应带 RetCode、存储形式、SHA256、Segment；分段格式 `JobID4 | TotalSize4 | Offset4 | SegLen2 | Data`。
- mDNS：未关联 `_ISp._udp`，已关联 `_ISo._udp`；App Info.plist 的 `NSBonjourServices` 必须包含两者。
- 数值缩放：模板 `scale` 是系数（如 0.1 表示 1 位小数，`scaleDecimals = -log10(scale)`）；线上值为整数原始值，显示值 = 原始值 × 系数；`scaled16/32` 线上为 `scale 字节 MSB + int16/int32 LE`（3/5 字节）。

## 协议实现要点（控制器侧）

- 连接流程：IP 走 `GBUDPTransport` + `GBReliableTransport` 同步握手，`connect(host:port:deviceDIDHex:)` 需要设备 DID（可从 mDNS TXT 或明文产品信息获得）；BLE 由 App 层 CoreBluetooth 连接 GATT（`0xFFF0`/`0xFFF1`/`0xFFF2`）后调用 `connectBLE(identifier:attMTU:deviceDIDHex:send:)`，把通知帧送入 `handleBLEFrame(_:)`，ATT MTU 变化时调用 `updateBLEAttMTU(_:)`；快照 `GBInspectorSnapshot.transportKind/bleIdentifier/attMTU/mss` 反映当前承载，BLE 会话 `GBSessionInfo.micLength` 为 4。
- BLE 配网流程：`requestNetConfig(_:)` 发 0x4F 等 0x50；`waitForNetConfigResult(timeout:)` 收 0x51（早到结果会缓存）；`configureNetwork(_:responseTimeout:resultTimeout:)` 串联两者，RetCode/StatusCode 非 0 抛 `InspectorError.netConfig(code:)`。StatusReport=0 时返回 `result=nil`，由 App 断开 BLE 后转 LAN/mDNS 确认。
- 配置关联：`PBKDFParamReq 0x11` → `Resp 0x12` → `Pake1/2/3/Result 0x13-0x16` → `AttestReq/Resp 0x17/0x18`（可请求证书链）→ `ProvisionConfig 0x19` → `ProvisionResult 0x1A`。口令来源必须与设备能力匹配（设备拒绝不支持来源并返回 `0x02 PARAM_INVALID`）。
  - 静态：`GBPasscodeSource.staticPasscode (0x00)`；动态 PIN：`productDynamicPIN (0x01)` / `configDynamicPIN (0x02)`；No-OOB：`0xFF`、空口令、设备能力低 6 位全 0。
  - ProvisionConfig TLV8：`0x00 DID(11)`、`0x01 UTC(4 LE)`、`0x02 UnitID(11)`、`0x03 UnitName(≤16 UTF-8)`；`LTK_ID = SHA256(LTK)` 前 4 字节。
- 会话建立：`SessionReq 0x46`（LTK_ID4、C_PubKey33、HMAC16）→ `SessionRsp 0x47` → `SessionFinish 0x48`（含 UTC）。会话建立后安全帧加密，MsgID 双向计数；设备可在关闭时发送 `SessionClose 0x49`。
- 本地模型：`LocalModelRequest 0x0F`（`JobID u32 LE | Offset u32 LE`），响应 `0x10` 首段带 RetCode / 存储形式 / SHA256 / Segment；分段 `JobID4 | TotalSize4 | Offset4 | SegLen2 | Data`，控制器按 offset 循环拉取至收齐并校验。
- 业务 TLV：业务 tag 2 字节 `CID<<8 | PID/AID/EID`（CID 高字节在前），嵌套 tag 1 字节 PID（控制器用 `GBTLVItem.encodeNested/decodeNested` 编码方法输入）；响应失败项 `[tag2][0x00][feedback u16 LE]`，成功项 `[tag2][varLen][value]`。
- 操作码：属性读 `0x58/0x59`、写 `0x5A/0x5B`、定时写 `0x5C`、方法 `0x5D/0x5E`、定时方法 `0x5F`、上报 `0x60`、事件 `0x61`、心跳 `0x4A`、ACL 查询 `0x21/0x22`、删除 `0x23/0x24`、通知 `0x25`。不支持的操作码回 `0xFF | opcode`。
- 业务返回码（`retCode`）：`0 SUCCESS`、`1 FAILURE`、`11 PARTIAL_SUCCESS`、`12 VALID_TIME_EXPIRED`、`13 TIMED_VALIDATION_UNSUPPORTED`、`14 TIME_NOT_SYNCHRONIZED`。
- 线程模型：`GBInspectorClient` 为 `@unchecked Sendable`，内部串行队列 `io.openxiot.gb.inspector.client`；操作通过 `isBusy` 串行化。
- 日志：`InspectorLogger` 默认缓冲 20,000 条；每条日志包含 level/category/title/detail/direction/opcode/peer/hex。

## 构建与测试

```bash
swift build
swift test
```

测试位于 `Tests/`：

- 协议栈测试（Codec / Crypto / Transport / Stack / Pairing）覆盖设备端与共享协议实现；`Tests/GBPairingTests/GBDeviceQRCodeTests.swift` 覆盖附录 E.1 载荷、CRC16/IH、E.1.7 口令、base64url、HTTPS fragment、`m` 厂商扩展、No-OOB 限制、旧版兼容与配置来源选择。
- BLE 测试：`Tests/GBPairingTests/GBBLEAdvertisementTests.swift` 覆盖广播布局/解析/校验；`Tests/GBStackTests/GBNetConfigTests.swift` 覆盖 TLV/响应/结果编解码与 MSS；`Tests/GBInspectorKitTests/GBInspectorBLEProvisioningTests.swift` 用 `handleBLEFrame`/`sendDatagram` 回环验证 BLE 同步、关联、4 字节 MIC 会话、NetConfig 成功/拒绝/失败/超时、StatusReport=0、ATT MTU 更新、断开清理及 IP 承载拒绝。
- 控制器测试位于 `Tests/GBInspectorKitTests/GBInspectorClientTests.swift`，全部为回环集成测试：用 `GBDeviceServer` 的真实协议实现配合 `sendDatagram` 重定向与客户端直连，无需真实网络或 mDNS：
  - `testFullControllerFlowWithLoopbackServer`：完整流程（同步、产品信息、静态关联、会话、模型查询、属性读写、定时写、方法调用、心跳、ACL 查询/删除、日志断言）。
  - `testEventReportDeliveryAndDoorSensorRead`：门窗传感器模板、事件上报、加密产品信息、关闭会话。
  - `testNoOOBAndDynamicPasscodeAssociation`：动态 PIN / No-OOB 关联，以及设备拒绝不匹配口令来源。
  - `testManualDIDConnectValidationAndUnknownOpcodeHandling`：手动 DID 校验与未知操作码处理。
