# GB 设备核心库设计

本仓库提供 GB 智能家居互联互通（第 1 部分：局域网接入要求）的 Swift 共享实现，最低支持 macOS 14 与 iOS 17，供独立应用依赖：

- 设备模拟器 `gb-device-simulator-for-mac`：依赖 `GBDeviceCoreKit`，使用 `GBStack` 的设备端服务与 `GBModel` 物模型。
- macOS 设备调试器 `gb-device-inspector-for-mac`：依赖 `GBDeviceCoreKit` 与 `GBInspectorKit`，使用控制器状态机、DNS-SD 浏览、模型解析与日志工具。
- iPhone 设备调试器 `gb-device-inspector-for-iphone`：依赖 `GBDeviceCoreKit` 与 `GBInspectorKit`，通过扫描模拟器二维码添加设备并复用同一控制器引擎。

## 分层结构

```
GBDeviceCoreKit (聚合库, @_exported)
  GBCodec        字节序、变长整数、TLV/TLV8、属性值编解码、CBOR
  GBCrypto       P-256、AES-CCM、HMAC/HKDF/PBKDF2、PAKE、测试设备凭据
  GBModel        产品规范/模板/定义、运行时实例、约束校验、物模型 CBOR 编码
  GBTransport    传输帧、可靠传输（同步/分片/ACK/重传）、安全会话编解码、mDNS、UDP、BLE/IP 对端承载
  GBStack        设备端服务编排（关联、会话、ACL、产品信息、模型查询、业务交互、BLE 入口、NetConfig）
  GBPairing      配网二维码（附录 E.1 表 E.1 + base64url + m 厂商扩展）与 BLE 广播（表 8-1-7）编解码与严格校验

GBInspectorKit
  GBInspectorClient   控制器协议状态机（串行队列）
  GBMDNSBrowser       DNS-SD 发现
  GBRemoteModelParser 设备本地模型 CBOR 解析
  InspectorModels     业务值 TLV 解析/编码与结果类型
  InspectorLog        分层调试日志环形缓冲
```

## 配网二维码（`GBPairing`）

- `GBDeviceQRCode` 按附录 E.1 表 E.1 编码：`gb=<base64url(表 E.1 载荷)>&m=<可选 v1. 厂商扩展>`（也支持 HTTPS fragment 封装）。表 E.1 携带 Version/Capability/RFU 头部、VendorID、BrandID、ProductInfoQueryID、DescriptionCode、11 位 E.1.7 静态口令、可选 Manu 与小端 CRC16/IH。能力位 2（scan product QR）与 5（static passcode）必须置位，口令来源固定 `0x03 scanProductQR`，No-OOB 禁止携带。`parse(_:)` 仍兼容旧版 `gb://?...` 与 `gb-t-46456://add?v=1|2`，`encodedString()` 始终输出 E.1。实现约定、厂商扩展 `m` 布局与校验规则详见 `doc/PAIRING_QR.md`。
- 模拟器在设备启动后以实际监听端口、LAN 地址与当前配置生成并展示二维码（纠错等级 Q、4 模块静区），持久化加载时迁移旧记录的能力位与 E.1.7 静态口令；iPhone 调试器用 `AVCaptureMetadataOutput` 扫描二维码后调用 `GBDeviceQRCode.parse(_:)` 得到连接目标、E.1 元数据与关联口令/来源。
- 口令来源选择（`preferredPasscodeSource(for:)`）与设备端 `GBDeviceServer` 口令解析规则保持一致；No-OOB 不携带二维码。
- E.1.7 口令校验在 `GBCodec/GBManualPasscode`；表 E.1 二进制、base64url 与 `m` 厂商扩展在 `GBPairing/GBAppendixE1QRCode`；编解码只依赖 Foundation，不依赖 UI/系统扫码框架，可跨 macOS / iOS 复用。

## 物模型设计（对齐 xiot-core 思路）

| 层级 | xiot-core 概念 | 本项目实现 | 资源/代码 |
| --- | --- | --- | --- |
| 产品规范 | 基础定义库（设备/服务/属性/动作/事件/格式/单位） | `GBSpecification` | `Sources/GBModel/GBSpecification.swift`、`Resources/gb-spec.json` |
| 产品模板 | 设备模板（型号无关的必选/可选能力组合） | `GBDeviceTemplate` / `GBServiceTemplate` / `GBPropertyTemplate` / `GBActionTemplate` / `GBEventTemplate` | `Sources/GBModel/GBDeviceTemplate.swift`、`Resources/templates/*.json`（83 个） |
| 产品定义 | 具体产品的设备实例描述 | `GBProductDefinition` | 复用模板结构体，`Resources/products/*.json`（83 个） |
| 运行时实例 | DeviceInstance → Service → Property / Action / Event | `GBDeviceInstance` / `GBService` / `GBProperty` / `GBActionInstance` / `GBEventInstance` | `Sources/GBModel/GBDeviceInstance.swift` |
| 访问与约束 | Access + ConstraintValue + PropertyValue | `GBAccess`、`GBPropertyConstraint`、`GBPropertyValue`、`validate(_:)` | `Sources/GBModel/GBAccess.swift`、`GBDeviceInstance.swift` |
| 模型编码 | 物模型 CBOR 数据集 | `GBModelEncoder` | `Sources/GBModel/GBModelEncoder.swift` |

关键设计点：

- **多语言描述**：`LocalizedText` 仅支持 `en-US` / `zh-CN` / `zh-TW`，解码兼容旧版纯字符串；界面语言与物模型描述分离，切换界面语言不影响协议。
- **URN 命名空间**：所有规范、模板、产品定义使用 `gb-t-46456` 命名空间。
- **设备类型码**：`GBDeviceTypeInfo` 从 URN 的 8 位十六进制类型码低 4 位解析 CategoryID（两个 ASCII 字符，如 `5730` → `W0`），并据此推导 CategoryCode、modelID、默认类别。
- **属性值格式**：`GBFormat` 覆盖 bool、uint8/16/32、int8/16/32、bitmask8/16、string、uint8[]、scaled16/32；`GBValueCodec` 负责线上编码。`scaled16/32` 线上格式为 `scale 字节 MSB + int16/int32 LE`，模板 `scale` 是系数（0.1 表示 1 位小数），运行时 `displayValue = raw × scaleCoefficient`，约束范围与 value-list 针对原始整数。
- **属性校验**：写入先按格式校验（整数范围、字符串 max-length），再按声明约束校验（value-list 或 value-range + step，bitmask 按已定义位集合校验）；失败映射为业务反馈码 2/10。
- **动作与事件**：`GBActionInstance.handler` 可注入模拟动作执行结果；事件参数从服务属性定义中解析，通过 `GBDeviceServer.emitEvent` 向具备读权限的会话上报。
- **默认值**：bool=false，数值取 value-range 最小值（无范围取 0），固件版本 `"1.0.0"`，型号 `"GB-SIM"`，字符串空串，uint8[] 空字节串。

## 协议栈分层

### `GBCodec`

- 字节序读写（小端为主，必要处大端）：`ByteCoding.swift`。
- 变长整数：1/2/3 字节编码（`GBVarLength`），最大 65535。
- 业务 TLV（2 字节 tag，`[CID][PID/AID/EID]`）与嵌套 TLV（1 字节 tag，PID），用于属性读/写、方法入参出参、事件参数；TLV8 用于配网 ProvisionConfig。
- 属性值编解码：`GBValueCodec`（严格长度校验在 `GBStack` 的 `decodeWireValueStrict`）。
- CBOR：用于 `GBModelEncoder` 生成第 4 部分物模型数据。

### `GBCrypto`

- P-256 素域与点运算（压缩/解压、ECDH）、AES-128-CCM（MIC 8/16）、HMAC-SHA256、HKDF-SHA256、PBKDF2-HMAC-SHA256。
- `GBPAKE`：PAKE 证明方/验证方轮次、确认值校验、`keyDerivationMaterial(ke:)` 派生 `i2rKey` / `r2iKey` / `attestationChallenge`；NoOOB 固定常量校验与派生。
- `GBCredentials`：内置测试设备证书链（866 字节 DER）与证明签名（64 字节）。

### `GBTransport`

- `GBTransportFrame`：可靠/不可靠帧编码，标志含可靠位与帧类型（同步握手、数据、ACK 等）。
- `GBReliableTransport`：同步握手（SyncRequest / SyncResponse / SyncConfirm，回显响应方 nonce）、分片重组、累积 ACK、延迟/立即 ACK、乱序缓存、重复丢弃、超时指数退避重传与最大重试、不可靠帧透传。
- `GBSessionCodec`：明文帧与加密帧、SessionFlag、DID 标志镜像；`GBSessionCipher` 负责 AES-CCM 加解密、nonce/AAD 计算、MsgHeader 混淆、MsgID 重放窗口；`GBPeer` 定义对端地址。
- `GBMDNSAdvertisement` / `GBMDNSAdvertiser`：未关联 `_ISp._udp` 与已关联 `_ISo._udp` 记录及 TXT 编码，通过系统 `dnssd` 注册。
- `GBUDPTransport`：基于 `Network.framework` 的 UDP 收发。`GBPeer` 区分 `.ip` 与 `.ble` 承载（`GBPeer(bleIdentifier:)` 控制器侧、`GBPeer(bleConnHandle:)` 设备侧）；`GBReliableTransport.setMSS(_:)` 支持 BLE ATT MTU 变化后调整分片大小。
- BLE（非 IP）承载：`GBSessionCodec.nonIPMICLength = 4`；会话建立后 `GBSessionCipher(micLength: 4)` 使用 4 字节 MIC（关联/会话建立阶段仍为 8 字节）。

### `GBStack`

`GBDeviceServer` 是设备端编排核心，内部串行队列处理所有协议事件：

1. **传输/会话预处理**：`handleDatagram` 解码传输帧并通过每对端 `GBReliableTransport` 解出消息；再按会话层明文/密文分发。
2. **配置关联**（`+Association.swift`）：关联窗口管理、PBKDFParamReq/Resp、PAKE M1-M3、AttestReq/Resp、ProvisionConfig/Result。成功后写 ACL、同步 UTC、关闭窗口并切换到已关联 mDNS 广播。
3. **会话建立**（`+Session.swift`）：SessionReq/Rsp/Finish/Close、LTK 查找、C 公钥 HMAC 校验、TK/SK 派生、会话 ID 与方向管理。
4. **ACL**（`+ACL.swift`）：查询/删除、权限判定、删除通知与清除会话、删除最后一条记录的恢复出厂。
5. **产品信息与本地模型查询**（`+ProductInfo.swift`）：ProductInfoResponse、LocalModelResponse 分段与 JobID/Offset 续传状态。
6. **业务交互**（`+Business.swift`）：属性读/写、定时写、方法调用、定时调用、属性上报、事件上报与错误映射；本地 API `setProperty` / `reportProperty` / `emitEvent` 供模拟器应用使用。
7. **BLE 与 NetConfig**（`+BLE.swift` / `+NetConfig.swift` / `GBNetConfig.swift`）：`handleBLEFrame(connHandle:attMTU:data:)` 入口按 `max(23, ATT_MTU) - 7` 设置 MSS 并送入可靠传输，`bleDisconnected(connHandle:)` 清理会话/待处理会话/关联/缓存；`setNetConfigHandler` 处理加密会话内 `0x4F` 并回复 `0x50`（RetCode 11：非 BLE 承载、权限不足、格式错误或未注册回调）；`reportNetConfigResult(_:)` 向最近活跃的非 IP 会话发送 `0x51`。

## `GBInspectorKit`

- `GBInspectorClient` 控制器状态机：`idle → connecting → synced → associated → sessionActive`，提供产品信息、配置关联、安全会话、本地模型查询、属性/方法业务、ACL 查询删除、心跳与详细分层日志埋点。
- `GBMDNSBrowser`：浏览 `_ISp._udp` / `_ISo._udp`，解析主机、地址、端口与 TXT。
- `GBRemoteModelParser`：将设备本地 CBOR 模型转换为 `GBRemoteModel` / 服务 / 属性 / 动作 / 事件，并按 `scale` / valueRange 计算小数位与系数。
- BLE 控制器入口：`connectBLE(identifier:attMTU:deviceDIDHex:send:)`、`handleBLEFrame(_:)`、`updateBLEAttMTU(_:)`，以及 NetConfig `requestNetConfig(_:)` / `waitForNetConfigResult(timeout:)` / `configureNetwork(_:)`；`GBBLEAdvertisement` 提供完整广播解析与 CoreBluetooth 服务数据值解析助手。
- 集成测试使用 `LoopbackLink` 将控制器 `sendDatagram` 接到真实 `GBDeviceServer.handleDatagram` 做回环验证；BLE 回环测试把 `send` 闭包接到 `GBDeviceServer.handleBLEFrame`，不依赖真实网络、CoreBluetooth 或 mDNS。

## 测试

- `GBCodecTests`：字节序、变长整数、TLV/TLV8、值编解码、CBOR。
- `GBCryptoTests`：AES-CCM、KDF/凭据、NoOOB 常量、PAKE 全流程。
- `GBTransportTests`：帧编解码、同步握手与分片、重传退避、会话加密/篡改/DID 镜像/会话 ID。
- `GBStackTests`：完整配置关联→会话→产品信息→模型查询→属性读写/定时/方法/不支持操作码→ACL 查询/删除→出厂重置、明文产品信息与窗口关闭、PAKE 忙/非法点、事件上报。
- `GBPairingTests`：附录 E.1 二维码、BLE 广播编解码/校验。
- `GBStackTests`：NetConfig TLV/响应/结果与 BLE MSS。
- `GBInspectorKitTests`：控制器完整流程、事件上报与关闭会话、动态 PIN / No-OOB / 不匹配口令来源、手动 DID 校验与未知操作码、BLE 配网回环（4 字节 MIC、NetConfig 成功/拒绝/失败/超时、StatusReport=0、MTU 更新、断开清理、IP 承载拒绝）。
