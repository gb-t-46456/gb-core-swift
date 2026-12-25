# GB 设备配网二维码格式

设备模拟器在设备启动后展示配网二维码，iPhone 调试器扫描二维码即可添加设备。二维码内容由核心库 `GBPairing` 模块的 `GBDeviceQRCode` 统一编码与解析，模拟器与调试器必须复用该实现，不要各自拼接或解析字符串。

## 1. URI 结构

二维码内容是一个 URI，UTF-8 编码，查询参数按 `application/x-www-form-urlencoded` 风格使用 `URLComponents` 百分号编码（不是表单 `+` 空格编码）：

```
gb://?did=<22hex>&host=<host>&port=<port>&psrc=<2hex>&ps=<11digits>[&name=<text>]
```

示例：

```
gb://?did=0123456789abcdef01234567&host=192.168.1.20&port=41000&psrc=00&ps=12345678901&name=Living%20Room%20Light
```

二维码只携带建立连接与配置关联所需的最小字段（`did`、`host`、`port`、`psrc`、`ps`）以及可选的设备名称 `name`。`gb` scheme 本身即标识本配网格式，因此不再携带动作 `add` 与版本参数 `v`；`cap`、`cat`、`catcode`、`model`、`piq`、`type` 也不出现在二维码中：控制器连接设备后通过明文 `ProductInfoRequest (0x0D)` 读取 ModelID、CategoryCode、产品信息查询 ID 等元数据。

## 2. 字段

| 字段 | 必填 | 格式 | 说明 |
| --- | --- | --- | --- |
| `did` | 是 | 22 位十六进制 | 设备 DID，11 字节；编码输出小写，解析接受大小写 |
| `host` | 是 | IP 地址或主机名 | 设备 UDP 端点所在地址，控制器直接连接该地址；不包含 `[]`、协议、端口、路径；1..255 字符 |
| `port` | 是 | 十进制整数 | 设备实际监听的 UDP 端口，1..65535，禁止前导零（`0` 除外，但 0 非法） |
| `psrc` | 是 | 2 位十六进制 | 配置关联口令来源，取值见下表；解析接受大小写 |
| `ps` | 除 No-OOB 外必填 | 11 位 ASCII 数字 | 配置关联口令；`psrc=ff`（No-OOB）时不出现，其余来源必须为 11 位数字 |
| `name` | 否 | UTF-8 文本 | 设备展示名，1..128 字符，不能含控制字符，不能有首尾空白 |

### 口令来源 `psrc`

| 值 | `GBPasscodeSource` | 用途 |
| --- | --- | --- |
| `00` | `staticPasscode` | 静态口令 |
| `01` | `productDynamicPIN` | 产品动态 PIN（使用设备动态口令/静态口令回退） |
| `02` | `configDynamicPIN` | 配网动态 PIN（使用设备动态口令/静态口令回退） |
| `03` | `scanProductQR` | 设备扫描产品二维码 |
| `04` | `scanConfigQR` | 产品扫描配网二维码（动态口令） |
| `05` | `nfc` | NFC |
| `ff` | `noOOB` | 无 OOB，口令为空，URI 中不携带 `ps` |

`GBDeviceQRCode.preferredPasscodeSource(for:)` 根据设备能力位与动态口令给出模拟器应使用的来源：No-OOB 能力（低 6 位全 0）→ `ff`；存在动态口令且能力含 `configPIN`/`productPIN` → 对应动态来源；否则优先静态口令，再按其他能力位选择。实际关联时设备端 `GBDeviceServer` 按同一规则解析口令：动态来源使用 `dynamicPasscode ?? staticPasscode`，其余来源使用 `staticPasscode`。

## 3. 解析与校验规则

`GBDeviceQRCode.parse(_:)` 与 `encodedString()` 执行以下严格校验：

- 当前格式 URI 固定为 scheme `gb`（不区分大小写）、空 host（`gb://?...`）、空 path 或 `/`；拒绝非空 host、userinfo、URL 端口、fragment、额外 path。
- 查询键区分大小写；未知键忽略以兼容未来扩展；重复键、缺失必填键直接报错。
- `GBDeviceQRCodeError` 细分错误：`malformedPayload`、`unsupportedScheme`、`unsupportedAction`、`unsupportedVersion`、`missingField`、`duplicateField`、`invalidField(field:reason:)`；`LocalizedError` 提供英文描述。
- 十六进制字段必须非空、偶数位、仅含 `0-9a-fA-F`；不使用 `Data(hex:)` 的宽松清理（它允许空格/`0x` 前缀）。
- 编码输出字段顺序固定为：`did`、`host`、`port`、`psrc`、`ps`（非 No-OOB 时）、`name`（有值时）；十六进制统一小写，`encodedString()` 始终输出 `gb://?...`。
- 解析前忽略内容首尾空白/换行，其余不做纠正。
- `passcodeSource == .noOOB` 时 `ps` 必须省略或为空；其他来源 `ps` 必须存在且为 11 位 ASCII 数字。
- 兼容旧版 `gb-t-46456://add?v=1|2`：`parse(_:)` 仍接受该 scheme 与动作 `add`；`v=1` 校验额外字段（`cap`、`cat`、`catcode`、`model`、`piq` 必填，`type` 可选）并保留在 `GBDeviceQRCode` 的可选属性 `capability` / `categoryID` / `categoryCode` / `modelID` / `productInfoQueryID` / `typeURN` 中；`v=2` 只接受最小字段。旧版解析结果再次 `encodedString()` 时统一输出 `gb://?...`，当前格式解析结果中上述元数据属性均为 `nil`。

## 4. 生命周期与安全

1. 模拟器设备启动并完成 UDP 端口绑定后，读取实际监听端口，选择口令来源，生成二维码并展示；设备未启动时不展示可扫描二维码，配对卡片提示先启动设备。
2. 二维码中的 `host` 是模拟器所在主机在局域网中的 IPv4 地址（优先非回环 `en*` 接口，其次 `utun`/其他非回环接口，再次主机名 `.local`，最后回退 `127.0.0.1`）；`port` 必须是实际绑定端口（配置端口为 0 时为系统分配端口）。
3. 设备配置关联窗口关闭时，二维码仍可展示但关联会被设备拒绝（`windowClosed`）；界面提示用户重新打开关联窗口或恢复出厂重置。
4. 二维码包含配置关联口令（或动态口令），属于敏感信息；只在可信网络内展示，不要截图外传。关联成功后控制器保存设备配置与 LTK，后续会话恢复不再依赖口令。
5. `name` 仅用于设备列表展示与连接前确认；连接后控制器从设备产品信息读取 ModelID、CategoryCode、ProductInfoQueryID 等并更新本地保存的设备信息。

## 5. Swift 用法

```swift
import GBDeviceCoreKit

// 设备端（模拟器）：从配置生成
let qr = try GBDeviceQRCode(
    configuration: configuration,
    host: lanIPv4,
    port: actualPort
)
let payload = try qr.encodedString()

// 控制器端（iPhone）：解析扫码结果
let code = try GBDeviceQRCode.parse(scannedPayload)
// code.did / code.host / code.port / code.passcode / code.passcodeSource / code.name
```

## 6. 测试

`Tests/GBPairingTests/GBDeviceQRCodeTests.swift` 覆盖：`gb://` 最小字段往返、旧版 v1/v2 解析与转码、可选 `name` 省略、No-OOB 省略口令、动态口令与 IPv6 host、首尾空白、配置构造与来源选择、非法 envelope（scheme/host/path/fragment）、缺失/重复字段、当前格式与旧版各字段长度/格式校验以及口令来源与口令组合校验。
