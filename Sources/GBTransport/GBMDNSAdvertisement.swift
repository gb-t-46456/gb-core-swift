import Foundation
import GBCodec

// MARK: - TXT encoding

/// A single DNS-SD TXT entry (`key=value`), RFC 6763 §6.
public struct GBDNSTXTEntry: Sendable, Equatable, Hashable {
    public var key: String
    public var value: String

    public init(_ key: String, _ value: String) {
        self.key = key
        self.value = value
    }

    public func encoded() -> Data {
        let bytes = Array("\(key)=\(value)".utf8)
        precondition(bytes.count <= 255, "TXT entry \(key) exceeds 255 bytes")
        var data = Data([UInt8(bytes.count)])
        data.append(contentsOf: bytes)
        return data
    }
}

/// Wire-format TXT record blob accepted by `DNSServiceRegister`.
public struct GBDNSTXTRecord: Sendable, Equatable {
    public private(set) var entries: [GBDNSTXTEntry]

    public init(_ entries: [GBDNSTXTEntry]) {
        self.entries = entries
    }

    public func encoded() -> Data {
        var data = Data()
        for entry in entries {
            data.append(entry.encoded())
        }
        return data
    }

    public subscript(key: String) -> String? {
        entries.first { $0.key == key }?.value
    }

    public var isEmpty: Bool { entries.isEmpty }
}

// MARK: - Unassociated advertisement (8.1.1.5)

/// Advertised while the device is waiting for configuration association
/// (`_ISp._udp.local`).
public struct GBUnassociatedAdvertisement: Sendable, Equatable {
    /// 11-byte device identifier, rendered as 22 hex characters in mDNS.
    public var deviceID: Data
    public var brandID: String
    public var categoryID: String
    public var descriptionCode: String
    /// Capability bitmask defined in 8.1.1.1.4.
    public var capability: UInt16
    public var productInfoQueryID: String
    public var extendData: String?
    public var port: UInt16
    /// Low nibble = broadcast version, high nibble = transport version.
    public var version: UInt8

    public static let serviceType = "_ISp._udp"
    public static let domain = "local."

    public init(
        deviceID: Data,
        brandID: String = "0",
        categoryID: String = "00",
        descriptionCode: String = "000",
        capability: UInt16,
        productInfoQueryID: String = "1000",
        extendData: String? = nil,
        port: UInt16,
        version: UInt8 = 0x00
    ) {
        self.deviceID = deviceID
        self.brandID = brandID
        self.categoryID = categoryID
        self.descriptionCode = descriptionCode
        self.capability = capability
        self.productInfoQueryID = productInfoQueryID
        self.extendData = extendData
        self.port = port
        self.version = version
    }

    public var deviceIDHex: String { deviceID.hexString }

    /// Instance name is the DeviceID hex string (22 characters).
    public var instanceName: String { deviceIDHex }

    public var serviceName: String { "\(instanceName).\(Self.serviceType).\(Self.domain)" }

    public var txtEntries: [GBDNSTXTEntry] {
        var entries: [GBDNSTXTEntry] = [
            GBDNSTXTEntry("Version", String(version)),
            GBDNSTXTEntry("DeviceID", deviceIDHex),
            GBDNSTXTEntry("BrandID", brandID),
            GBDNSTXTEntry("CategoryID", categoryID),
            GBDNSTXTEntry("DescriptionCode", descriptionCode),
            GBDNSTXTEntry("Capability", String(capability)),
            GBDNSTXTEntry("ProductInfoQueryID", productInfoQueryID)
        ]
        if let extendData, !extendData.isEmpty {
            entries.append(GBDNSTXTEntry("ExtendData", String(extendData.prefix(64))))
        }
        return entries
    }

    public var txtRecord: GBDNSTXTRecord { GBDNSTXTRecord(txtEntries) }
}

// MARK: - Associated advertisement (8.1.1.5)

/// Advertised after configuration association succeeds (`_ISo._udp.local`).
public struct GBAssociatedAdvertisement: Sendable, Equatable {
    public var deviceID: Data
    /// Associated capability bitmask: bit0 config, bit1 control, bit2 bridge,
    /// bit3 proxy control, bit4 proxy config, bit5 proxy enabled.
    public var capability: UInt16
    public var productInfoQueryID: String
    public var modelID: Data
    public var heartbeatPeriod: UInt32
    public var port: UInt16
    public var version: UInt8

    public static let serviceType = "_ISo._udp"
    public static let domain = "local."

    public init(
        deviceID: Data,
        capability: UInt16,
        productInfoQueryID: String,
        modelID: Data,
        heartbeatPeriod: UInt32,
        port: UInt16,
        version: UInt8 = 0x00
    ) {
        self.deviceID = deviceID
        self.capability = capability
        self.productInfoQueryID = productInfoQueryID
        self.modelID = modelID
        self.heartbeatPeriod = heartbeatPeriod
        self.port = port
        self.version = version
    }

    public var deviceIDHex: String { deviceID.hexString }

    public var instanceName: String { deviceIDHex }

    public var serviceName: String { "\(instanceName).\(Self.serviceType).\(Self.domain)" }

    public var txtEntries: [GBDNSTXTEntry] {
        [
            GBDNSTXTEntry("Version", String(version)),
            GBDNSTXTEntry("Capability", String(capability)),
            GBDNSTXTEntry("ProductInfoQueryID", productInfoQueryID),
            GBDNSTXTEntry("ModelID", modelID.hexString),
            GBDNSTXTEntry("HeartbeatPeriod", String(heartbeatPeriod))
        ]
    }

    public var txtRecord: GBDNSTXTRecord { GBDNSTXTRecord(txtEntries) }
}

/// Capability bit helpers for the unassociated advertisement.
public enum GBDeviceCapability {
    public static let productPIN: UInt16 = 1 << 0
    public static let configPIN: UInt16 = 1 << 1
    public static let configScansProductQR: UInt16 = 1 << 2
    public static let productScansConfigQR: UInt16 = 1 << 3
    public static let nfc: UInt16 = 1 << 4
    public static let staticPasscode: UInt16 = 1 << 5
    public static let localCertificate: UInt16 = 1 << 8
    public static let wlan: UInt16 = 1 << 9
    public static let hasProductInfoQueryID: UInt16 = 1 << 10
    public static let notConfigurable: UInt16 = 1 << 11

    /// Default simulator capability: static passcode + QR scan source (bit 2,
    /// required together with bit 5 for E.1 pairing QR products) + WLAN + query ID.
    public static let simulatorDefault: UInt16 =
        staticPasscode | configScansProductQR | wlan | hasProductInfoQueryID
}
