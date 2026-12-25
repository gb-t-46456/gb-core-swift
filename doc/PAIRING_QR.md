# GB 设备配网二维码格式（附录 E.1）

设备模拟器在设备启动后展示配网二维码，iPhone 调试器扫描二维码即可添加设备。二维码内容由核心库 `GBPairing` 模块的 `GBDeviceQRCode` 统一编码与解析，模拟器与调试器必须复用该实现，不要各自拼接或解析字符串。

当前编码输出遵循《智能家居互联互通 第 1 部分：局域网接入要求》附录 E.1 表 E.1 的配网二维码载荷格式；`GBDeviceQRCode.parse(_:)` 同时保留对旧版 `gb://?...` 精简格式与 `gb-t-46456://add?v=1|2` 格式的解析兼容。

## 1. 编码结果（QR 文本）

二维码内容为 ASCII 字符串，总长度不得超过 128 个单字节字符。标准支持两种封装：

```
gb=<base64url(表 E.1 二进制载荷)>
gb=<base64url(表 E.1 二进制载荷)>&m=<可选厂商扩展>
```

或嵌入 HTTPS URL fragment：

```
https://<host>/<path>#gb=<base64url>&m=<可选厂商扩展>
```

本实现对外生成的规范形式为独立参数串 `gb=...` 或 `gb=...&m=...`；调用 `encodedString(httpsBaseURL:)` 可生成 HTTPS fragment 封装。参数顺序固定为 `gb` 在前、可选 `m` 在后；重复参数、未知参数、空值、缺少 `gb`、`m` 位于 `gb` 之前均会被拒绝。

### 标准未明确处的实现约定

附录 E.1 部分条款存在歧义或未给出具体数值，本实现采用以下约定（代码注释与测试同步约束）：

1. **编码字母表**：E.1.1 曾出现 “Base38” 字样，但各详细条款均按 Base64 URL 安全字母表描述。实现采用 RFC 4648 base64url（`A-Z a-z 0-9 - _`），**不带 `=` 填充**，并要求解码后重新编码与原串完全一致（拒绝非规范编码）。
2. **Version 字段**：3 bit 格式版本，标准未给出当前具体版本号；本实现固定 `GBAppendixE1.currentVersion = 1`，解析要求 `version == 1`。
3. **位序**：3 bit Version + 16 bit Capability + 5 bit RFU 按 **MSB 优先**打包到前 3 字节，RFU/padding 必须为 0：
   - `byte0 = (version << 5) | ((capability >> 11) & 0x1F)`
   - `byte1 = (capability >> 3) & 0xFF`
   - `byte2 = ((capability & 0x07) << 5) | rfu`
4. **CRC 字节序**：CRC16/IH 按 Part 1 通用多字节小端规则序列化（低字节在前、高字节在后）。CRC 计算本身按 MSB-first：多项式 `0xD823`、初值 `0xFFFF`、输出异或 `0x4948`。
5. **可选 `Manu` 判定**：二进制载荷在 OOBPasscode 之后只剩 CRC 的 2 字节时视为无厂商数据；否则剩余字节必须为 `ManuLen(1B, 1...255) + Manu(NB) + CRC(2B)`。
6. **封装参数顺序**：`gb` 必须为第一个参数，可选 `m` 紧随其后。
7. **`m` 厂商扩展格式**：附录 E.1 未在表 E.1 中给出局域网地址和完整 DID 字段，本实现定义 `v1.<base64url>` 扩展承载 LAN 端点与 DID 低 8 字节，详见第 4 节。

## 2. 表 E.1 二进制载荷

字段顺序与长度（未特别说明均为该字段独立字节）：

| 字段 | 长度 | 说明 |
| --- | --- | --- |
| Version + Capability + RFU | 3 B | Version 3 bit、Capability 16 bit、RFU 5 bit（置 0），MSB 优先打包 |
| VendorID | 3 B | 厂商 ID；本实现要求等于 DID 前 3 字节 |
| BrandID | 1 B | 品牌标识，单个可打印 ASCII（`0x20...0x7E`） |
| ProductInfoQueryIDLen | 1 B | `ProductInfoQueryID` 字节长度，`0...32` |
| ProductInfoQueryID | `Len` B | 产品信息查询 ID，可为空；模拟器取配置中的 `productInfoQueryID` |
| DescriptionCode | 3 B | 产品描述码，固定 3 字节；模拟器取配置中的 `descriptionCode` |
| OOBPasscode | 11 B | 11 位 ASCII 数字静态口令，必须满足附录 E.1.7（见第 3 节） |
| ManuLen | 1 B，可选 | 可选厂商数据长度，存在时 `1...255` |
| Manu | `ManuLen` B，可选 | 可选厂商数据 |
| CRC16/IH | 2 B | 对之前所有字节计算 CRC16/IH，小端序列化 |

最小长度：`3 + 3 + 1 + 1 + 3 + 11 + 2 = 24 B`（无 `Manu`、`ProductInfoQueryIDLen = 0`）。

`GBAppendixE1Payload` 提供表 E.1 载荷的构造、校验、`binaryData()`、`decode(binaryData:)`、`encodedBase64URL()` 与 `decodeBase64URL(_:)`。

## 3. 静态口令 E.1.7 与能力位约束

### 3.1 11 位静态口令（附录 E.1.7）

- 形式：`d1 d2 ... d10 d11`，共 11 位 ASCII 数字。
- 前 10 位 `d1...d10` 由工厂随机生成，且：
  - 禁止 10 位全部相同；
  - 禁止相邻数字严格连续递增或递减（相邻差值全部为 `+1` 或全部为 `-1`），例如 `0123456789`、`9876543210` 非法。
- 校验位 `d11` 计算：
  1. 从右向左交替权重：`d10` 权重 2、`d9` 权重 1、……、`d1` 权重 1（即从左起索引 0 权重 1、索引 1 权重 2 交替）。
  2. 每位 `digit × weight` 若大于 9 则减 9，求和得到 `S`。
  3. `d11 = (10 - (S mod 10)) mod 10`。
- 印刷分组 `XXXX-XXX-XXXX` 仅为可读性，连字符不参与校验，也不得出现在二维码载荷中。

有效示例：`48291736501`、`90785634123`、`31415926539`、`27182818289`。

`GBManualPasscode` 提供 `checkDigit(forFirst10:)`、`isValid(_:)`、`isAllowedFirst10(_:)`、`formatted(_:)`；`GBDeviceConfiguration.makeRandomPasscode()` 生成满足 E.1.7 的口令。旧版 `gb://` / `gb-t-46456://` 二维码解析仍接受任意 11 位数字，但重新按 E.1 编码时要求口令通过 E.1.7 校验。

### 3.2 能力位与口令来源

- 带 E.1 配网二维码的产品必须同时设置能力位：
  - bit 2（`GBDeviceCapability.configScansProductQR` = `0x0004`）：设备扫描产品二维码；
  - bit 5（`GBDeviceCapability.staticPasscode` = `0x0020`）。
- E.1 二维码使用**静态口令**，控制器关联时口令来源固定为 `.scanProductQR`（`0x03`）。
- **No-OOB 产品**（能力低 6 位全 0）不得携带 E.1 二维码；`GBDeviceQRCode(configuration:...)` 与 `encodedString()` 会拒绝。
- `GBDeviceQRCode.preferredPasscodeSource(for:)`：No-OOB → `.noOOB`；同时具备能力位 2 与 5 → `.scanProductQR`；否则保留旧版来源选择顺序。
- 模拟器默认能力位 `GBDeviceCapability.simulatorDefault = staticPasscode | configScansProductQR | wlan | hasProductInfoQueryID`（`0x0624`），新增静态 OOB 预设为 `0x0624`、动态 PIN 预设为 `0x0625`、No-OOB 为 `0x0000`。

## 4. 可选厂商扩展 `m`

附录 E.1 的 `m` 参数用于厂商自定义扩展，内容限定为 RFC 3986 unreserved 字符（`A-Z a-z 0-9 - . _ ~`）。

本实现定义以下格式以携带局域网 UDP 端点与完整 DID：

```
m = v1.<base64url(binary)>
```

二进制布局（多字节端口为大端）：

| 字段 | 长度 | 说明 |
| --- | --- | --- |
| vendorDID | 8 B | 完整 DID 的后 8 字节；完整 DID = `VendorID(3B) + vendorDID(8B)` |
| addressType | 1 B | `1` = IPv4（4 字节）；`2` = 主机名或 IPv6 文本（UTF-8） |
| addressLength | 1 B | 地址字节长度 `1...255` |
| address | `addressLength` B | IPv4 4 字节或主机名/IPv6 文本 |
| port | 2 B | UDP 端口，`1...65535`，大端 |

- IPv4 场景二进制长度固定 `8 + 1 + 1 + 4 + 2 = 16 B`，base64url 为 22 字符，加上 `v1.` 共 25 字符。
- 主机名为严格点分十进制 IPv4 时使用 `addressType = 1`，否则使用 `addressType = 2`（主机名或 IPv6 文本，如 `device.local`、`fe80::1`）。
- `GBAppendixE1ConnectionHint` 提供该扩展的构造、`encodedString()` 与 `decode(_:)`。
- `GBAppendixE1QRCode` 可解析任意合法 `m`；若 `m` 不以 `v1.` 开头则 `connectionHint = nil`。若以 `v1.` 开头但内容非法则直接报错。
- `GBDeviceQRCode.parse(_:)` 需要局域网连接信息，因此要求 `m` 为可识别的 `v1.` 扩展并能还原 11 字节 DID；缺失或未知 `m` 时抛出 `missingField("m")`。

## 5. 解析与校验规则

`GBDeviceQRCode.parse(_:)` 与 `encodedString()` 执行以下校验：

- 整体为单字节 ASCII，首尾空白/换行忽略，总长度 `<= 128`。
- 独立参数串不能以 `?` 开头，不能包含 scheme；HTTPS 封装仅支持 `https://`，必须包含 `#fragment`，拒绝 userinfo/password、空 host、多个 `#`，fragment 内为 `gb`/`m` 参数。
- `gb`：base64url 严格解码，禁止填充、非法字母表、非规范编码、空值、长度 `% 4 == 1`。
- 表 E.1 解码校验：最小长度、RFU 为 0、Version 为 1、能力位 2 与 5 置位、VendorID 3 字节、BrandID 可打印 ASCII、PIQ 长度 `<= 32`、DescriptionCode 3 字节、口令满足 E.1.7、`ManuLen`/`Manu` 长度一致、无尾部多余字节、CRC16/IH 匹配。
- 模拟器生成时硬性限制总长 `<= 128`；推荐 `gb` 参数不超过 64 字符、`m` 参数不超过 30 字符（`GBAppendixE1.recommendedMaxGBParameterLength` / `recommendedMaxVendorExtensionLength`）。
- `GBDeviceQRCodeError` 细分错误：`malformedPayload`、`unsupportedScheme`、`unsupportedAction`、`unsupportedVersion`、`missingField`、`duplicateField`、`invalidField(field:reason:)`；`LocalizedError` 提供英文描述。

### 旧格式兼容

`parse(_:)` 仍接受以下旧版格式；解析结果再次 `encodedString()` 时统一输出附录 E.1 格式：

- `gb://?did=<22hex>&host=<host>&port=<port>&psrc=<2hex>&ps=<11digits>`（最小配对集，No-OOB 省略 `ps`）；
- `gb-t-46456://add?v=2&...`（最小配对集）；
- `gb-t-46456://add?v=1&...`（额外保留 `cap`、`cat`、`catcode`、`model`、`piq`、`type` 到 `GBDeviceQRCode` 可选属性，忽略 `name`）。

旧版载荷中的 11 位口令与能力位如果无法满足 E.1（如口令不满足 E.1.7、缺少能力位 2/5、No-OOB 等），解析仍可成功用于展示，但 `encodedString()` 会报错，提示无法转换为 E.1 二维码。

## 6. `GBDeviceQRCode` 字段

解析/构造后的 `GBDeviceQRCode` 统一暴露：

- 连接与配对：`did`（11 B）、`host`、`port`、`passcode`、`passcodeSource`（E.1 固定 `.scanProductQR`）。
- E.1 元数据：`formatVersion`、`capability`、`vendorID`、`brandID`、`descriptionCode`、`productInfoQueryIDData`、`productInfoQueryID`（可打印 ASCII 时提供）、`manufacturerData`、`vendorExtension`。
- 旧版 v1 兼容元数据：`categoryID`、`categoryCode`、`modelID`、`typeURN`（E.1 二维码不携带，为 `nil`，连接后由明文产品信息补全）。
- 构造方式：
  - `GBDeviceQRCode(configuration:host:port:passcodeSource:)`：从 `GBDeviceConfiguration` 生成，默认 `.scanProductQR`，要求能力位 2+5、非 No-OOB、静态口令满足 E.1.7；从配置的 `did`、`brandID`、`descriptionCode`、`productInfoQueryID`、`passcode` 填充表 E.1；`m` 由 host/port 与 DID 后 8 字节自动生成。
  - 完整字段 `init(...)`：可显式指定 `formatVersion`、`vendorID`、`brandID`、`descriptionCode`、`productInfoQueryIDData`、`manufacturerData`、`vendorExtension` 等。
- `encodedString(httpsBaseURL:)`：始终输出附录 E.1 格式，`validate()` 后编码；未指定 `vendorExtension` 时自动用 `GBAppendixE1ConnectionHint` 生成 `v1.` 扩展。

## 7. 生命周期、安全与显示

1. 模拟器设备启动并完成 UDP 端口绑定后，读取实际监听端口，生成并展示二维码；设备未启动时不展示可扫描二维码。
2. `host` 是模拟器所在主机在局域网中的地址（优先非回环 `en*` 接口 IPv4，其次其他非回环接口，再次主机名 `.local`，最后回退 `127.0.0.1`）；`port` 必须是实际绑定端口（配置为 0 时为系统分配端口）。
3. 设备配置关联窗口关闭时，二维码仍可展示但关联会被设备拒绝（`windowClosed`）；界面提示用户重新打开关联窗口或恢复出厂重置。
4. 二维码包含静态配对口令，属于敏感信息；只在可信网络内展示，不要截图外传。关联成功后控制器保存设备配置与 LTK，后续会话恢复不再依赖口令。
5. 二维码不携带设备名称；控制器默认显示 `GB Device <DID 后 4 位>`，连接后从明文产品信息更新 ModelID、CategoryCode、ProductInfoQueryID 等。
6. 二维码显示要求（附录 E.1.4）：纠错等级不低于 M（恶劣/复杂环境推荐 Q 或 H），四周静区至少 4 个模块。模拟器使用 CoreImage `CIQRCodeGenerator`、纠错等级 `Q`，并在渲染时显式添加 4 模块白边静区。
7. 持久化迁移：模拟器加载旧版保存的设备记录时，对非 No-OOB 设备补齐能力位 2+5；若静态口令不是有效 E.1.7 口令则重新生成一个有效口令并持久化，确保旧设备也能显示 E.1 二维码。

## 8. Swift 用法

```swift
import GBDeviceCoreKit

// 设备端（模拟器）：从配置生成 E.1 二维码
let qr = try GBDeviceQRCode(
    configuration: configuration, // 能力位含 2+5、静态口令满足 E.1.7、非 No-OOB
    host: lanIPv4,
    port: actualPort
)
let payload = try qr.encodedString()

// 可选：HTTPS fragment 封装
let httpsPayload = try qr.encodedString(httpsBaseURL: URL(string: "https://example.com/add")!)

// 控制器端（iPhone）：解析扫码结果（兼容 E.1 与旧版格式）
let code = try GBDeviceQRCode.parse(scannedPayload)
// code.did / code.host / code.port / code.passcode / code.passcodeSource
// code.formatVersion / code.capability / code.vendorID / code.brandID
// code.descriptionCode / code.productInfoQueryIDData / code.vendorExtension

// 直接处理表 E.1 载荷（不需要连接提示）
let e1 = try GBAppendixE1QRCode.parse(scannedPayload)
let payloadObject = try GBAppendixE1Payload.decodeBase64URL(gbBase64URLString)
let passcode = "48291736501"
assert(GBManualPasscode.isValid(passcode))
```

## 9. 测试

`Tests/GBPairingTests/GBDeviceQRCodeTests.swift` 覆盖：

- E.1.7 校验位、禁用序列、有效/无效口令；
- CRC16/IH 向量（`"123456789"` → `0x6918`，字节 `1...9` → `0xBE4B`）；
- 表 E.1 二进制字段布局、MSB 优先头部打包、`Manu` 可选字段、小端 CRC 与往返；
- E.1 `base64url` 严格性、独立参数串与 HTTPS fragment 封装；
- `m` 的 IPv4 / 主机名 / IPv6 / 端口往返与异常长度；
- No-OOB 禁止携带 E.1 二维码、能力位与口令来源约束；
- 旧版 v1/v2/`gb://` 解析兼容与转 E.1 编码；
- 配置构造校验、字段长度/格式校验与 envelope 拒绝规则。
