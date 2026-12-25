// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "GBDeviceCore",
    platforms: [.macOS(.v14), .iOS(.v17)],
    products: [
        .library(name: "GBDeviceCoreKit", targets: ["GBDeviceCoreKit"]),
        .library(name: "GBInspectorKit", targets: ["GBInspectorKit"]),
    ],
    targets: [
        .target(name: "GBCodec"),
        .target(
            name: "GBCrypto",
            dependencies: ["GBCodec"],
            resources: [.process("Resources")]
        ),
        .target(
            name: "GBModel",
            dependencies: ["GBCodec"],
            resources: [
                .copy("Resources/templates"),
                .copy("Resources/products"),
                .copy("Resources/gb-spec.json"),
            ]
        ),
        .target(name: "GBTransport", dependencies: ["GBCodec", "GBCrypto"]),
        .target(
            name: "GBStack",
            dependencies: ["GBCodec", "GBCrypto", "GBModel", "GBTransport"]
        ),
        .target(
            name: "GBPairing",
            dependencies: ["GBCodec", "GBModel", "GBTransport", "GBStack"]
        ),
        .target(
            name: "GBDeviceCoreKit",
            dependencies: ["GBCodec", "GBCrypto", "GBModel", "GBTransport", "GBStack", "GBPairing"]
        ),
        .target(
            name: "GBInspectorKit",
            dependencies: ["GBDeviceCoreKit"]
        ),
        .testTarget(name: "GBCodecTests", dependencies: ["GBCodec"]),
        .testTarget(name: "GBCryptoTests", dependencies: ["GBCrypto"]),
        .testTarget(name: "GBTransportTests", dependencies: ["GBTransport", "GBCrypto"]),
        .testTarget(name: "GBStackTests", dependencies: ["GBStack", "GBCodec", "GBCrypto", "GBModel", "GBTransport"]),
        .testTarget(name: "GBPairingTests", dependencies: ["GBPairing", "GBDeviceCoreKit"]),
        .testTarget(name: "GBInspectorKitTests", dependencies: ["GBInspectorKit", "GBDeviceCoreKit"]),
    ],
    swiftLanguageModes: [.v5]
)
