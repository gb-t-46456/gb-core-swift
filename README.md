# gb-core-swift

智能家居互联互通（GB 智能家居互联互通 第 1 部分：局域网接入要求，T/GB 46456）协议栈、物模型、配网二维码编解码与控制器协议引擎的 Swift 共享库，供 macOS 设备模拟器、macOS 调试器与 iPhone 调试器共同依赖。

本仓库是一个独立的 Swift Package，不包含任何 App 界面代码：

| Product | 说明 |
| --- | --- |
| `GBDeviceCoreKit` | 聚合库（`@_exported` 导出 `GBCodec` / `GBCrypto` / `GBModel` / `GBTransport` / `GBStack` / `GBPairing`），设备端应用与控制器应用都优先依赖它 |
| `GBInspectorKit` | 控制器协议引擎：连接/关联/会话/业务/ACL 状态机、DNS-SD 浏览、本地模型解析、分层调试日志；依赖 `GBDeviceCoreKit` |

设备端 App 仓库：[gb-device-simulator-for-mac](https://github.com/gb-t-46456/gb-device-simulator-for-mac)

控制器 App 仓库：[gb-device-inspector-for-mac](https://github.com/gb-t-46456/gb-device-inspector-for-mac)、[gb-device-inspector-for-iphone](https://github.com/gb-t-46456/gb-device-inspector-for-iphone)

## 模块

```
Sources/GBCodec/         字节序、变长整数、TLV / TLV8、属性值编解码、CBOR、E.1.7 口令校验
Sources/GBCrypto/        P-256、AES-CCM、HMAC/HKDF/PBKDF2、PAKE、设备测试凭据
                         Resources/test_credentials.json
Sources/GBModel/         产品规范/模板/定义、运行时物模型、约束与访问、GBModel 编码器
                         Resources/gb-spec.json、templates/*.json、products/*.json
Sources/GBTransport/     传输帧、可靠传输（分片/ACK/重传/同步握手）、安全会话编解码、
                         mDNS 广播、UDP 传输；IP / BLE（非 IP）对端承载
Sources/GBStack/         设备端服务：关联、会话、ACL、产品信息、模型查询、业务交互；
                         BLE 帧入口/断开（0xFFF0 服务）、NetConfig 0x4F/0x50/0x51 配网
Sources/GBPairing/       配网二维码格式（附录 E.1 表 E.1 载荷 + base64url + 厂商扩展 m）编解码与校验；
                         BLE 配网广播 GBBLEAdvertisement（表 8-1-7）解析/构造
Sources/GBDeviceCoreKit/ 聚合 library product（@_exported 全部共享模块）
Sources/GBInspectorKit/  控制器协议引擎：GBInspectorClient、GBMDNSBrowser、
                         GBRemoteModelParser、InspectorModels、InspectorLog
Tests/                   GBCodecTests、GBCryptoTests、GBTransportTests、
                         GBStackTests、GBPairingTests、GBInspectorKitTests
doc/DESIGN.md            架构设计说明
doc/PAIRING_QR.md        配网二维码格式规范（附录 E.1，兼容旧版 gb:// / gb-t-46456://）
```

- 纯 Swift 实现，不使用 Java / xiot-core 运行时或任何第三方 Swift 依赖；仅依赖系统框架（Foundation、CryptoKit、CommonCrypto、dnssd、Network）。库代码不引入 CoreBluetooth；BLE 连接由 App 层 CoreBluetooth 管理并通过 `GBInspectorClient.connectBLE` / `handleBLEFrame` 注入。
- Swift 5 语言模式（`swiftLanguageModes: [.v5]`），最低 macOS 14 / iOS 17。
- 物模型 URN 命名空间为 `gb-t-46456`；模板与产品 JSON 的 `description` 支持 `en-US` / `zh-CN` / `zh-TW`。
- 资源通过 SwiftPM `Bundle.module` 加载，作为 Xcode Package 依赖时资源 bundle 会自动打包进 App。

## 使用方式

Swift Package：

```swift
dependencies: [
    .package(url: "https://github.com/gb-t-46456/gb-core-swift.git", from: "0.6.0"),
],
targets: [
    .target(
        name: "YourTarget",
        dependencies: [
            .product(name: "GBDeviceCoreKit", package: "gb-core-swift"),
        ]
    ),
]
```

XcodeGen：

```yaml
packages:
  GBDeviceCore:
    url: https://github.com/gb-t-46456/gb-core-swift.git
    from: 0.6.0

targets:
  YourApp:
    dependencies:
      - package: GBDeviceCore
        product: GBDeviceCoreKit
      # 控制器应用按需再加 GBInspectorKit
```

## 构建与测试

```bash
swift build
swift test
```

测试覆盖协议编解码、密码学与 PAKE、可靠传输与会话加密（含 BLE 4 字节 MIC）、BLE 配网广播、NetConfig TLV/响应/结果、设备端完整流程（关联 → 会话 → 模型查询 → 属性/方法/事件 → ACL → 出厂重置）以及控制器 IP/BLE 回环集成流程，不依赖真实网络或 mDNS。

设计详情见 `doc/DESIGN.md`，配网二维码格式见 `doc/PAIRING_QR.md`，开发约定见 `AGENTS.md`。
