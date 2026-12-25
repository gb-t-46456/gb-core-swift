# GB 设备配网二维码格式（v1）

设备模拟器在设备启动后展示配网二维码，iPhone 调试器扫描二维码即可添加设备。二维码内容由核心库 `GBPairing` 模块的 `GBDeviceQRCode` 统一编码与解析，模拟器与调试器必须复用该实现，不要各自拼接或解析字符串。

## 1. URI 结构

二维码内容是一个 URI，UTF-8 编码，查询参数按 `application/x-www-form-urlencoded` 风格使用 `URLComponents` 百分号编码（不是表单 `+` 空格编码）：

```
gb-t-46456://add?v=1&did=<22hex>&host=<host>&port=<port>&psrc=<2hex>&ps=<11digits>&cap=<4hex>&cat=<2chars>&catcode=<6hex>&model=<hex>&piq=<queryId>[&name=<text>][&type=<urn>]
```

示例：

```
gb-t-46456://add?v=1&did=0123456789abcdef01234567&host=192.168.1.20&port=41000&psrc=00&ps=12345678901&cap=0620&cat=W0&catcode=005730&model=00474253573001000100&piq=1000&name=Living%20Room%20Light&type=urn%3Agb-t-46456%3Adevice%3Acolor-lighting%3A00005730%3Agb%3Acolor-lighting%3A1
```

## 2. 字段

| 字段 | 必填 | 格式 | 说明 |
| --- | --- | --- | --- |
| `v` | 是 | 十进制整数 | 格式版本，当前固定为 `1` |
| `did` | 是 | 22 位十六进制 | 设备 DID，11 字节；编码输出小写，解析接受大小写 |
| `host` | 是 | IP 地址或主机名 | 设备 UDP 端点所在地址，控制器直接连接该地址；不包含 `[]`、协议、端口、路径；1..255 字符 |
| `port` | 是 | 十进制整数 | 设备实际监听的 UDP 端口，1..65535，禁止前导零（`0` 除外，但 0 非法） |
| `psrc` | 是 | 2 位十六进制 | 配置关联口令来源，取值见下表；解析接受大小写 |
| `ps` | 除 No-OOB 外必填 | 11 位 ASCII 数字 | 配置关联口令；`psrc=ff`（No-OOB）时不出现，其余来源必须为 11 位数字 |
| `cap` | 是 | 4 位十六进制 | 设备能力位掩码（`GBDeviceCapability`），如 `0620` |
| `cat` | 是 | 2 个 ASCII 字母/数字 | CategoryID，如 `W0` |
| `catcode` | 是 | 6 位十六进制 | CategoryCode，3 字节，原样传给关联/产品信息展示 |
| `model` | 是 | 偶数位十六进制 | ModelID，1..64 字节；编码输出小写 |
| `piq` | 是 | 1..64 个可打印 ASCII | 产品信息查询 ID，通常为 `1000` |
| `name` | 否 | UTF-8 文本 | 设备展示名，1..128 字符，不能含控制字符，不能有首尾空白 |
| `type` | 否 | URI 文本 | 设备类型 URN，必须能被 `GBDeviceTypeInfo(urn:)` 解析，如 `urn:gb-t-46456:device:color-lighting:00005730:gb:color-lighting:1` |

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

- URI 只接受 scheme `gb-t-46456`（不区分大小写）、host `add`（不区分大小写）、空 path 或 `/`；拒绝 userinfo、URL 端口、fragment、额外 path。
- 查询键区分大小写；未知键忽略以兼容未来扩展；重复键、缺失必填键、未知版本号直接报错。
- `GBDeviceQRCodeError` 细分错误：`malformedPayload`、`unsupportedScheme`、`unsupportedAction`、`unsupportedVersion`、`missingField`、`duplicateField`、`invalidField(field:reason:)`；`LocalizedError` 提供英文描述。
- 十六进制字段必须非空、偶数位、仅含 `0-9a-fA-F`；不使用 `Data(hex:)` 的宽松清理（它允许空格/`0x` 前缀）。
- 编码输出字段顺序固定为：`v`、`did`、`host`、`port`、`psrc`、`ps`（非 No-OOB 时）、`cap`、`cat`、`catcode`、`model`、`piq`、`name`（有值时）、`type`（有值时）；十六进制统一小写。
- 解析前忽略内容首尾空白/换行，其余不做纠正。
- `passcodeSource == .noOOB` 时 `ps` 必须省略或为空；其他来源 `ps` 必须存在且为 11 位 ASCII 数字。

## 4. 生命周期与安全

1. 模拟器设备启动并完成 UDP 端口绑定后，读取实际监听端口，选择口令来源，生成二维码并展示；设备未启动时不展示可扫描二维码，配对卡片提示先启动设备。
2. 二维码中的 `host` 是模拟器所在主机在局域网中的 IPv4 地址（优先非回环 `en*` 接口，其次 `utun`/其他非回环接口，再次主机名 `.local`，最后回退 `127.0.0.1`）；`port` 必须是实际绑定端口（配置端口为 0 时为系统分配端口）。
3. 设备配置关联窗口关闭时，二维码仍可展示但关联会被设备拒绝（`windowClosed`）；界面提示用户重新打开关联窗口或恢复出厂重置。
4. 二维码包含配置关联口令（或动态口令），属于敏感信息；只在可信网络内展示，不要截图外传。关联成功后控制器保存设备配置与 LTK，后续会话恢复不再依赖口令。
5. `name`、`type`、`cap`、`cat`、`catcode`、`model`、`piq` 用于设备列表展示、连接前预填与调试参考；真正建立连接与关联所需的最小字段是 `did`、`host`、`port`、`psrc`、`ps`（No-OOB 除外）。

## 5. Swift 用法

```swift
import GBDeviceCoreKit

// 设备端（模拟器）：从配置生成
let qr = try GBDeviceQRCode(
    configuration: configuration,
    host: lanIPv4,
    port: actualPort,
    typeURN: typeURN
)
let payload = try qr.encodedString()

// 控制器端（iPhone）：解析扫码结果
let code = try GBDeviceQRCode.parse(scannedPayload)
// code.did / code.host / code.port / code.passcode / code.passcodeSource ...
```

## 6. 测试

`Tests/GBPairingTests/GBDeviceQRCodeTests.swift` 覆盖：完整字段往返、可选字段省略、No-OOB 省略口令、动态口令与 IPv6 host、首尾空白、配置构造与来源选择、非法 envelope（scheme/action/version/path/fragment）、缺失/重复字段、各字段长度/格式校验以及口令来源与口令组合校验。
