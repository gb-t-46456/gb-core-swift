import Foundation
import GBCodec
import GBTransport
import GBStack

/// BLE provisioning GATT identifiers and legacy advertising layout
/// (Part 1 §7.1.5 table 7-1-11, §8.1.2.1 table 8-1-7).
public enum GBBLEConstants {
    public static let serviceUUID: UInt16 = 0xFFF0
    public static let notifyCharacteristicUUID: UInt16 = 0xFFF1
    public static let writeCharacteristicUUID: UInt16 = 0xFFF2

    public static let adTypeFlags: UInt8 = 0x01
    public static let adTypeServiceData16: UInt8 = 0x16
    public static let flagsLEGeneralDiscoverable: UInt8 = 0x06

    public static let maxAdvertisementLength = 31
    /// Service data fixed part: UUID(2) + version(1) + DID(11) + brand(1)
    /// + category(2) + description(3) + capability(2).
    public static let fixedServiceDataLength = 22
    public static let minAdvertisementLength = 27
    public static let maxAdvertisementLengthWithExtendData = 31

    public static let deviceIDLength = 11
    public static let brandIDLength = 1
    public static let categoryIDLength = 2
    public static let descriptionCodeLength = 3
    public static let productInfoQueryIDLength = 4
    public static let extendDataMaxLength = 4

    /// Low nibble of the ADV `Version` byte is the advertisement version; the
    /// high nibble carries the provisioning transport version.
    public static let advertisementVersionMask: UInt8 = 0x0F
}

/// Errors thrown while encoding or parsing BLE provisioning advertisements.
public enum GBBLEAdvertisementError: Error, Equatable, Sendable {
    case invalidDeviceIDLength(Int)
    case invalidBrandID(String)
    case invalidCategoryID(String)
    case invalidDescriptionCode(String)
    case invalidProductInfoQueryID(String)
    case invalidExtendData(String)
    case productInfoQueryIDRequired
    case invalidFlags(UInt8)
    case payloadTooLong(Int)
    case malformedAdvertisement(String)
    case missingFlags
    case missingServiceData
    case invalidServiceData(String)
    case unsupportedServiceUUID(UInt16)
}

extension GBBLEAdvertisementError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .invalidDeviceIDLength(let count):
            return "BLE ADV DeviceID must be 11 bytes (got \(count))"
        case .invalidBrandID(let value):
            return "Invalid BLE ADV BrandID '\(value)' (expected 1 alphanumeric char)"
        case .invalidCategoryID(let value):
            return "Invalid BLE ADV CategoryID '\(value)' (expected 2 alphanumeric chars)"
        case .invalidDescriptionCode(let value):
            return "Invalid BLE ADV DescriptionCode '\(value)' (expected 3 alphanumeric chars)"
        case .invalidProductInfoQueryID(let value):
            return "Invalid BLE ADV ProductInfoQueryID '\(value)' (expected 4 alphanumeric chars)"
        case .invalidExtendData(let value):
            return "Invalid BLE ADV ExtendData '\(value)' (expected 0...4 alphanumeric chars)"
        case .productInfoQueryIDRequired:
            return "BLE ADV capability bit 10 is set but ProductInfoQueryID is missing"
        case .invalidFlags(let value):
            return String(format: "Invalid BLE ADV Flags 0x%02X (expected 0x06)", value)
        case .payloadTooLong(let count):
            return "BLE ADV payload is too long (\(count) bytes, max 31)"
        case .malformedAdvertisement(let reason):
            return "Malformed BLE ADV: \(reason)"
        case .missingFlags:
            return "BLE ADV is missing the Flags AD structure"
        case .missingServiceData:
            return "BLE ADV is missing the 16-bit Service Data AD structure"
        case .invalidServiceData(let reason):
            return "Invalid BLE ADV service data: \(reason)"
        case .unsupportedServiceUUID(let uuid):
            return String(format: "Unsupported BLE service UUID 0x%04X (expected 0xFFF0)", uuid)
        }
    }
}

/// Legacy BLE advertising payload for GB provisioning (table 8-1-7).
///
/// Layout:
/// ```
/// AD0: Len=2, Type=0x01 (Flags), Value=0x06 (LE General Discoverable)
/// AD1: Len=1+22+extra, Type=0x16 (16-bit Service Data), UUID=0xFFF0 LE,
///      Version(1), DeviceID(11), BrandID(1 ASCII), CategoryID(2 ASCII),
///      DescriptionCode(3 ASCII), Capability(u16 LE), [ProductInfoQueryID(4) | ExtendData(0...4)]
/// ```
public struct GBBLEAdvertisement: Equatable, Hashable, Sendable {
    /// Flags AD value; always `0x06` (LE General Discoverable).
    public var flags: UInt8
    public var version: UInt8
    public var deviceID: Data
    public var brandID: String
    public var categoryID: String
    public var descriptionCode: String
    public var capability: UInt16
    /// Present when capability bit 10 (`GBDeviceCapability.hasProductInfoQueryID`)
    /// is set; 4 ASCII alphanumeric characters.
    public var productInfoQueryID: String?
    /// Optional trailing ASCII alphanumeric data (0...4 characters) when
    /// capability bit 10 is clear.
    public var extendData: String?

    public init(
        version: UInt8,
        deviceID: Data,
        brandID: String,
        categoryID: String,
        descriptionCode: String,
        capability: UInt16,
        productInfoQueryID: String? = nil,
        extendData: String? = nil,
        flags: UInt8 = GBBLEConstants.flagsLEGeneralDiscoverable
    ) {
        self.flags = flags
        self.version = version
        self.deviceID = deviceID
        self.brandID = brandID
        self.categoryID = categoryID
        self.descriptionCode = descriptionCode
        self.capability = capability
        self.productInfoQueryID = productInfoQueryID
        self.extendData = extendData
    }

    /// Builds the advertisement configuration from a device configuration,
    /// applying the same defaults as the NimBLE device adapter (missing ID
    /// strings fall back to `'0'`, ProductInfoQueryID falls back to `"1000"`).
    public init(configuration: GBDeviceConfiguration, associated: Bool) throws {
        let version = configuration.broadcastVersion & GBBLEConstants.advertisementVersionMask
        let deviceID = configuration.did
        guard deviceID.count == GBBLEConstants.deviceIDLength else {
            throw GBBLEAdvertisementError.invalidDeviceIDLength(deviceID.count)
        }
        let brand = Self.paddedID(configuration.brandID, length: GBBLEConstants.brandIDLength)
        let category = Self.paddedID(configuration.categoryID, length: GBBLEConstants.categoryIDLength)
        let desc = Self.paddedID(configuration.descriptionCode, length: GBBLEConstants.descriptionCodeLength)
        var capability = configuration.capability
        if associated {
            capability |= GBDeviceCapability.notConfigurable
        } else {
            capability &= ~GBDeviceCapability.notConfigurable
        }
        var pid: String?
        var extend: String?
        if capability & GBDeviceCapability.hasProductInfoQueryID != 0 {
            let candidate = configuration.productInfoQueryID
            let value = candidate.utf8.count == GBBLEConstants.productInfoQueryIDLength ? candidate : "1000"
            guard Self.isIDString(value, length: GBBLEConstants.productInfoQueryIDLength) else {
                throw GBBLEAdvertisementError.invalidProductInfoQueryID(value)
            }
            pid = value
        } else if let raw = configuration.extendData, !raw.isEmpty {
            let bytes = Array(raw.utf8.prefix(GBBLEConstants.extendDataMaxLength))
            guard Self.isIDBytes(bytes), !bytes.isEmpty else {
                throw GBBLEAdvertisementError.invalidExtendData(raw)
            }
            extend = String(decoding: bytes, as: UTF8.self)
        }
        self.init(
            version: version,
            deviceID: deviceID,
            brandID: brand,
            categoryID: category,
            descriptionCode: desc,
            capability: capability,
            productInfoQueryID: pid,
            extendData: extend
        )
    }

    public var advertisementVersion: UInt8 {
        version & GBBLEConstants.advertisementVersionMask
    }

    public var provisioningTransportVersion: UInt8 {
        (version >> 4) & 0x0F
    }

    /// Encodes the complete AD list (flags AD + service-data AD).
    public func encode() throws -> Data {
        guard flags == GBBLEConstants.flagsLEGeneralDiscoverable else {
            throw GBBLEAdvertisementError.invalidFlags(flags)
        }
        guard deviceID.count == GBBLEConstants.deviceIDLength else {
            throw GBBLEAdvertisementError.invalidDeviceIDLength(deviceID.count)
        }
        guard Self.isValidID(brandID, length: GBBLEConstants.brandIDLength) else {
            throw GBBLEAdvertisementError.invalidBrandID(brandID)
        }
        guard Self.isValidID(categoryID, length: GBBLEConstants.categoryIDLength) else {
            throw GBBLEAdvertisementError.invalidCategoryID(categoryID)
        }
        guard Self.isValidID(descriptionCode, length: GBBLEConstants.descriptionCodeLength) else {
            throw GBBLEAdvertisementError.invalidDescriptionCode(descriptionCode)
        }
        let hasPID = capability & GBDeviceCapability.hasProductInfoQueryID != 0
        var extra = Data()
        if hasPID {
            guard let pid = productInfoQueryID,
                  Self.isValidID(pid, length: GBBLEConstants.productInfoQueryIDLength)
            else {
                throw GBBLEAdvertisementError.invalidProductInfoQueryID(productInfoQueryID ?? "")
            }
            extra.append(contentsOf: pid.utf8)
        } else if let extendData {
            let bytes = Array(extendData.utf8)
            guard bytes.count <= GBBLEConstants.extendDataMaxLength, Self.isIDBytes(bytes) else {
                throw GBBLEAdvertisementError.invalidExtendData(extendData)
            }
            extra.append(contentsOf: bytes)
        }
        let serviceDataLength = GBBLEConstants.fixedServiceDataLength + extra.count
        let ad1Length = 1 + serviceDataLength // AD type + service data (incl. UUID)
        let totalLength = 3 + 1 + ad1Length
        guard totalLength <= GBBLEConstants.maxAdvertisementLength else {
            throw GBBLEAdvertisementError.payloadTooLong(totalLength)
        }

        var out = Data()
        out.append(contentsOf: [0x02, GBBLEConstants.adTypeFlags, flags])
        out.append(UInt8(ad1Length))
        out.append(GBBLEConstants.adTypeServiceData16)
        out.appendLE(GBBLEConstants.serviceUUID)
        out.append(version)
        out.append(deviceID)
        out.append(contentsOf: brandID.utf8)
        out.append(contentsOf: categoryID.utf8)
        out.append(contentsOf: descriptionCode.utf8)
        out.appendLE(capability)
        out.append(extra)
        return out
    }

    /// Parses a complete legacy advertising payload (AD structures).
    public static func parse(_ data: Data) throws -> GBBLEAdvertisement {
        let bytes = [UInt8](data)
        guard bytes.count >= 3, bytes.count <= GBBLEConstants.maxAdvertisementLength else {
            throw GBBLEAdvertisementError.malformedAdvertisement("length \(bytes.count) out of range 3...31")
        }
        var hasFlags = false
        var flags: UInt8 = 0
        var service: [UInt8]?
        var offset = 0
        while offset < bytes.count {
            let remaining = bytes.count - offset
            guard remaining >= 2 else {
                throw GBBLEAdvertisementError.malformedAdvertisement("truncated AD header at offset \(offset)")
            }
            let adLength = Int(bytes[offset])
            guard adLength >= 1, adLength <= remaining - 1 else {
                throw GBBLEAdvertisementError.malformedAdvertisement("invalid AD length \(adLength) at offset \(offset)")
            }
            let adType = bytes[offset + 1]
            let adData = Array(bytes[(offset + 2)..<(offset + 1 + adLength)])
            if adType == GBBLEConstants.adTypeFlags {
                guard adData.count == 1, adData[0] == GBBLEConstants.flagsLEGeneralDiscoverable else {
                    throw GBBLEAdvertisementError.invalidFlags(adData.count == 1 ? adData[0] : 0xFF)
                }
                flags = adData[0]
                hasFlags = true
            } else if adType == GBBLEConstants.adTypeServiceData16, service == nil {
                service = adData
            }
            offset += 1 + adLength
        }
        guard hasFlags else { throw GBBLEAdvertisementError.missingFlags }
        guard let service else { throw GBBLEAdvertisementError.missingServiceData }
        var parsed = try parseServiceData(service)
        parsed.flags = flags
        return parsed
    }

    /// Parses the 16-bit Service Data AD value (including the little-endian
    /// UUID, as carried in the advertisement).
    public static func parseServiceDataIncludingUUID(_ data: Data) throws -> GBBLEAdvertisement {
        try parseServiceData([UInt8](data))
    }

    /// Parses the Service Data value when the platform has already stripped
    /// the 16-bit UUID (for example a CoreBluetooth service-data value).
    public static func parseServiceDataPayload(_ data: Data) throws -> GBBLEAdvertisement {
        var bytes: [UInt8] = [
            UInt8(truncatingIfNeeded: GBBLEConstants.serviceUUID),
            UInt8(truncatingIfNeeded: GBBLEConstants.serviceUUID >> 8)
        ]
        bytes.append(contentsOf: data)
        return try parseServiceData(bytes)
    }

    private static func parseServiceData(_ service: [UInt8]) throws -> GBBLEAdvertisement {
        guard service.count >= GBBLEConstants.fixedServiceDataLength else {
            throw GBBLEAdvertisementError.invalidServiceData("length \(service.count) < 22")
        }
        let uuid = UInt16(service[0]) | (UInt16(service[1]) << 8)
        guard uuid == GBBLEConstants.serviceUUID else {
            throw GBBLEAdvertisementError.unsupportedServiceUUID(uuid)
        }
        var cursor = 2
        let version = service[cursor]
        cursor += 1
        let deviceID = Data(service[cursor..<(cursor + GBBLEConstants.deviceIDLength)])
        cursor += GBBLEConstants.deviceIDLength
        let brandBytes = Array(service[cursor..<(cursor + GBBLEConstants.brandIDLength)])
        cursor += GBBLEConstants.brandIDLength
        let categoryBytes = Array(service[cursor..<(cursor + GBBLEConstants.categoryIDLength)])
        cursor += GBBLEConstants.categoryIDLength
        let descBytes = Array(service[cursor..<(cursor + GBBLEConstants.descriptionCodeLength)])
        cursor += GBBLEConstants.descriptionCodeLength
        let capability = UInt16(service[cursor]) | (UInt16(service[cursor + 1]) << 8)
        cursor += 2

        guard isIDBytes(brandBytes) else {
            throw GBBLEAdvertisementError.invalidBrandID(String(decoding: brandBytes, as: UTF8.self))
        }
        guard isIDBytes(categoryBytes) else {
            throw GBBLEAdvertisementError.invalidCategoryID(String(decoding: categoryBytes, as: UTF8.self))
        }
        guard isIDBytes(descBytes) else {
            throw GBBLEAdvertisementError.invalidDescriptionCode(String(decoding: descBytes, as: UTF8.self))
        }

        var remaining = service.count - GBBLEConstants.fixedServiceDataLength
        var pid: String?
        if capability & GBDeviceCapability.hasProductInfoQueryID != 0 {
            guard remaining >= GBBLEConstants.productInfoQueryIDLength else {
                throw GBBLEAdvertisementError.invalidServiceData("ProductInfoQueryID missing")
            }
            let pidBytes = Array(service[cursor..<(cursor + GBBLEConstants.productInfoQueryIDLength)])
            guard isIDBytes(pidBytes) else {
                throw GBBLEAdvertisementError.invalidProductInfoQueryID(String(decoding: pidBytes, as: UTF8.self))
            }
            pid = String(decoding: pidBytes, as: UTF8.self)
            cursor += GBBLEConstants.productInfoQueryIDLength
            remaining -= GBBLEConstants.productInfoQueryIDLength
        }
        guard remaining <= GBBLEConstants.extendDataMaxLength else {
            throw GBBLEAdvertisementError.invalidServiceData("trailing data length \(remaining) > 4")
        }
        var extend: String?
        if remaining > 0 {
            let extendBytes = Array(service[cursor..<(cursor + remaining)])
            guard isIDBytes(extendBytes) else {
                throw GBBLEAdvertisementError.invalidExtendData(String(decoding: extendBytes, as: UTF8.self))
            }
            extend = String(decoding: extendBytes, as: UTF8.self)
        }
        return GBBLEAdvertisement(
            version: version,
            deviceID: deviceID,
            brandID: String(decoding: brandBytes, as: UTF8.self),
            categoryID: String(decoding: categoryBytes, as: UTF8.self),
            descriptionCode: String(decoding: descBytes, as: UTF8.self),
            capability: capability,
            productInfoQueryID: pid,
            extendData: extend
        )
    }

    // MARK: - Helpers

    private static func isIDByte(_ byte: UInt8) -> Bool {
        (byte >= 0x30 && byte <= 0x39) || (byte >= 0x41 && byte <= 0x5A) || (byte >= 0x61 && byte <= 0x7A)
    }

    private static func isIDBytes(_ bytes: [UInt8]) -> Bool {
        bytes.allSatisfy(isIDByte)
    }

    private static func isIDString(_ string: String, length: Int) -> Bool {
        let bytes = Array(string.utf8)
        return bytes.count == length && isIDBytes(bytes)
    }

    private static func isValidID(_ string: String, length: Int) -> Bool {
        isIDString(string, length: length)
    }

    private static func paddedID(_ string: String, length: Int) -> String {
        var bytes = Array(string.utf8)
        if bytes.count > length { bytes = Array(bytes.prefix(length)) }
        if bytes.count < length {
            bytes.append(contentsOf: [UInt8](repeating: 0x30, count: length - bytes.count))
        }
        return String(decoding: bytes, as: UTF8.self)
    }
}
