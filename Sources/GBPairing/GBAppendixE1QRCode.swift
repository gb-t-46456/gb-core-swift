import Foundation
import GBCodec
import GBTransport

/// Constants and primitive codecs for the GB Part 1 Appendix E.1 product
/// association QR payload.
public enum GBAppendixE1 {
    /// Format version in the 3-bit Version field. The standard does not state
    /// a concrete value; version 1 is used for this table-E.1 layout.
    public static let currentVersion: UInt8 = 1
    public static let maxEncodedLength = 128
    public static let recommendedMaxGBParameterLength = 64
    public static let recommendedMaxVendorExtensionLength = 30
    public static let maxProductInfoQueryIDLength = 32
    public static let vendorIDLength = 3
    public static let brandIDLength = 1
    public static let descriptionCodeLength = 3
    public static let passcodeLength = GBManualPasscode.length

    /// CRC16/IH defined by Part 1 (polynomial 0xD823, initial value 0xFFFF,
    /// output XOR 0x4948), computed MSB-first over the preceding bytes.
    public static func crc16IH(_ data: Data) -> UInt16 {
        var crc: UInt16 = 0xFFFF
        for byte in data {
            crc ^= UInt16(byte) << 8
            for _ in 0..<8 {
                if crc & 0x8000 != 0 {
                    crc = (crc << 1) ^ 0xD823
                } else {
                    crc <<= 1
                }
            }
        }
        return crc ^ 0x4948
    }

    /// RFC 4648 base64url without `=` padding.
    public static func base64URLEncode(_ data: Data) throws -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "=", with: "")
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
    }

    /// Strict RFC 4648 base64url decoder without `=` padding.
    public static func base64URLDecode(_ value: String, field: String = "gb") throws -> Data {
        guard !value.isEmpty else {
            throw GBDeviceQRCodeError.invalidField(field: field, reason: "must not be empty")
        }
        guard value.unicodeScalars.allSatisfy({ scalar in
            switch scalar.value {
            case 0x30...0x39, 0x41...0x5A, 0x61...0x7A, 0x2D, 0x5F:
                return true
            default:
                return false
            }
        }) else {
            throw GBDeviceQRCodeError.invalidField(field: field, reason: "must use base64url alphabet without padding")
        }
        guard value.unicodeScalars.count % 4 != 1 else {
            throw GBDeviceQRCodeError.invalidField(field: field, reason: "invalid base64url length")
        }
        var standard = value
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let padding = (4 - standard.unicodeScalars.count % 4) % 4
        if padding > 0 {
            standard += String(repeating: "=", count: padding)
        }
        guard let data = Data(base64Encoded: standard) else {
            throw GBDeviceQRCodeError.invalidField(field: field, reason: "invalid base64url data")
        }
        guard try base64URLEncode(data) == value else {
            throw GBDeviceQRCodeError.invalidField(field: field, reason: "non-canonical base64url data")
        }
        return data
    }

    static func isUnreservedVendorExtension(_ value: String) -> Bool {
        guard !value.isEmpty else { return false }
        return value.unicodeScalars.allSatisfy { scalar in
            switch scalar.value {
            case 0x30...0x39, 0x41...0x5A, 0x61...0x7A, 0x2D, 0x2E, 0x5F, 0x7E:
                return true
            default:
                return false
            }
        }
    }
}

/// Table E.1 binary payload before base64url encoding.
///
/// Layout:
/// `[Version(3 bit) | Capability(16 bit) | RFU(5 bit)] + VID(3B) + BrandID(1B)
///  + ProductInfoQueryIDLen(1B) + ProductInfoQueryID(Len B) + DescriptionCode(3B)
///  + OOBPasscode(11B) + [ManuLen(1B) + Manu(NB)] + CRC16(2B)`.
///
/// Bit fields are packed MSB-first, the 5-bit RFU/padding field is zero, and
/// the 16-bit CRC16/IH is serialized little-endian per Part 1's general
/// multi-byte integer rule.
public struct GBAppendixE1Payload: Equatable, Hashable, Sendable {
    public static let requiredCapabilityBits: UInt16 =
        GBDeviceCapability.configScansProductQR | GBDeviceCapability.staticPasscode

    public var version: UInt8
    public var capability: UInt16
    public var vendorID: Data
    public var brandID: String
    public var productInfoQueryID: Data
    public var descriptionCode: Data
    public var passcode: String
    public var manufacturerData: Data?

    public init(
        version: UInt8 = GBAppendixE1.currentVersion,
        capability: UInt16,
        vendorID: Data,
        brandID: String,
        productInfoQueryID: Data = Data(),
        descriptionCode: Data,
        passcode: String,
        manufacturerData: Data? = nil
    ) throws {
        self.version = version
        self.capability = capability
        self.vendorID = vendorID
        self.brandID = brandID
        self.productInfoQueryID = productInfoQueryID
        self.descriptionCode = descriptionCode
        self.passcode = passcode
        self.manufacturerData = manufacturerData
        try validate()
    }

    public var brandIDByte: UInt8? {
        brandID.utf8.first
    }

    public var productInfoQueryIDString: String? {
        guard !productInfoQueryID.isEmpty else { return nil }
        return String(data: productInfoQueryID, encoding: .utf8)
    }

    public func validate() throws {
        guard version == GBAppendixE1.currentVersion else {
            throw GBDeviceQRCodeError.invalidField(
                field: "version",
                reason: "unsupported E.1 payload version \(version)"
            )
        }
        guard capability & Self.requiredCapabilityBits == Self.requiredCapabilityBits else {
            throw GBDeviceQRCodeError.invalidField(
                field: "capability",
                reason: "E.1 QR products must set capability bits 2 (scan product QR) and 5 (static passcode)"
            )
        }
        guard vendorID.count == GBAppendixE1.vendorIDLength else {
            throw GBDeviceQRCodeError.invalidField(field: "vendorID", reason: "must be 3 bytes")
        }
        let brandScalars = Array(brandID.unicodeScalars)
        guard brandScalars.count == 1,
              let brandScalar = brandScalars.first,
              (0x20...0x7E).contains(brandScalar.value) else {
            throw GBDeviceQRCodeError.invalidField(field: "brandID", reason: "must be one printable ASCII byte")
        }
        guard productInfoQueryID.count <= GBAppendixE1.maxProductInfoQueryIDLength else {
            throw GBDeviceQRCodeError.invalidField(
                field: "productInfoQueryID",
                reason: "must be at most 32 bytes"
            )
        }
        guard descriptionCode.count == GBAppendixE1.descriptionCodeLength else {
            throw GBDeviceQRCodeError.invalidField(field: "descriptionCode", reason: "must be 3 bytes")
        }
        guard GBManualPasscode.isValid(passcode) else {
            throw GBDeviceQRCodeError.invalidField(
                field: "passcode",
                reason: "must be a valid 11-digit E.1.7 manual passcode"
            )
        }
        if let manufacturerData {
            guard (1...255).contains(manufacturerData.count) else {
                throw GBDeviceQRCodeError.invalidField(field: "manu", reason: "must be 1...255 bytes")
            }
        }
    }

    public func binaryData() throws -> Data {
        try validate()
        var data = Data()
        let capabilityHigh = UInt8((capability >> 11) & 0x1F)
        let capabilityMid = UInt8((capability >> 3) & 0xFF)
        let capabilityLow = UInt8((capability & 0x07) << 5)
        data.append(((version & 0x07) << 5) | capabilityHigh)
        data.append(capabilityMid)
        data.append(capabilityLow) // 5-bit RFU/padding = 0
        data.append(vendorID)
        data.append(brandIDByte ?? 0x30)
        data.append(UInt8(productInfoQueryID.count))
        data.append(productInfoQueryID)
        data.append(descriptionCode)
        data.append(Data(passcode.utf8))
        if let manufacturerData {
            data.append(UInt8(manufacturerData.count))
            data.append(manufacturerData)
        }
        var crc = GBAppendixE1.crc16IH(data)
        data.append(UInt8(truncatingIfNeeded: crc))
        crc >>= 8
        data.append(UInt8(truncatingIfNeeded: crc))
        return data
    }

    public func encodedBase64URL() throws -> String {
        try GBAppendixE1.base64URLEncode(binaryData())
    }

    public static func decode(binaryData data: Data) throws -> GBAppendixE1Payload {
        let bytes = [UInt8](data)
        // Header 3 + VID 3 + BrandID 1 + PIQLen 1 + DescriptionCode 3 + Passcode 11 + CRC 2
        guard bytes.count >= 24 else {
            throw GBDeviceQRCodeError.invalidField(field: "gb", reason: "payload is too short")
        }
        let version = (bytes[0] >> 5) & 0x07
        let capability = (UInt16(bytes[0] & 0x1F) << 11)
            | (UInt16(bytes[1]) << 3)
            | UInt16((bytes[2] >> 5) & 0x07)
        let rfu = bytes[2] & 0x1F
        guard rfu == 0 else {
            throw GBDeviceQRCodeError.invalidField(field: "rfu", reason: "padding bits must be zero")
        }
        var offset = 3
        guard bytes.count >= offset + 3 + 1 + 1 + 3 + 11 + 2 else {
            throw GBDeviceQRCodeError.invalidField(field: "gb", reason: "payload is truncated")
        }
        let vendorID = Data(bytes[offset..<(offset + 3)])
        offset += 3
        let brandByte = bytes[offset]
        offset += 1
        guard (0x20...0x7E).contains(brandByte) else {
            throw GBDeviceQRCodeError.invalidField(field: "brandID", reason: "must be one printable ASCII byte")
        }
        let brandID = String(UnicodeScalar(brandByte))
        let queryIDLength = Int(bytes[offset])
        offset += 1
        guard queryIDLength <= GBAppendixE1.maxProductInfoQueryIDLength else {
            throw GBDeviceQRCodeError.invalidField(field: "productInfoQueryIDLen", reason: "must be 0...32")
        }
        guard bytes.count >= offset + queryIDLength + 3 + 11 + 2 else {
            throw GBDeviceQRCodeError.invalidField(field: "gb", reason: "payload is truncated")
        }
        let productInfoQueryID = Data(bytes[offset..<(offset + queryIDLength)])
        offset += queryIDLength
        let descriptionCode = Data(bytes[offset..<(offset + 3)])
        offset += 3
        let passcodeBytes = Data(bytes[offset..<(offset + 11)])
        offset += 11
        guard let passcode = String(data: passcodeBytes, encoding: .utf8),
              GBManualPasscode.isValid(passcode) else {
            throw GBDeviceQRCodeError.invalidField(
                field: "passcode",
                reason: "must be a valid 11-digit E.1.7 manual passcode"
            )
        }
        let remaining = bytes.count - offset
        let manufacturerData: Data?
        if remaining == 2 {
            manufacturerData = nil
        } else {
            guard remaining >= 3 else {
                throw GBDeviceQRCodeError.invalidField(field: "gb", reason: "payload is truncated")
            }
            let manufacturerLength = Int(bytes[offset])
            offset += 1
            guard manufacturerLength > 0,
                  remaining == 1 + manufacturerLength + 2 else {
                throw GBDeviceQRCodeError.invalidField(field: "manu", reason: "invalid manufacturer data length")
            }
            manufacturerData = Data(bytes[offset..<(offset + manufacturerLength)])
            offset += manufacturerLength
        }
        guard bytes.count == offset + 2 else {
            throw GBDeviceQRCodeError.invalidField(field: "gb", reason: "unexpected trailing payload bytes")
        }
        let expectedCRC = GBAppendixE1.crc16IH(Data(bytes[0..<offset]))
        let actualCRC = UInt16(bytes[offset]) | (UInt16(bytes[offset + 1]) << 8)
        guard expectedCRC == actualCRC else {
            throw GBDeviceQRCodeError.invalidField(field: "crc16", reason: "CRC16/IH mismatch")
        }
        return try GBAppendixE1Payload(
            version: version,
            capability: capability,
            vendorID: vendorID,
            brandID: brandID,
            productInfoQueryID: productInfoQueryID,
            descriptionCode: descriptionCode,
            passcode: passcode,
            manufacturerData: manufacturerData
        )
    }

    public static func decodeBase64URL(_ value: String) throws -> GBAppendixE1Payload {
        let data = try GBAppendixE1.base64URLDecode(value, field: "gb")
        return try decode(binaryData: data)
    }
}

/// Vendor extension carried in the optional E.1.2 `m` parameter by this
/// implementation. It lets the iPhone inspector recover the LAN endpoint and
/// full DID without putting them in the `gb` payload (Table E.1 has no such
/// fields).
///
/// String form: `v1.<base64url(binary)>` using RFC 3986 unreserved characters.
/// Binary layout (big-endian):
/// `vendorDID(8B) + addressType(1B) + addressLength(1B) + address(NB) + port(2B)`.
/// addressType 1 = IPv4 (4 bytes), 2 = hostname or IPv6 text (UTF-8).
public struct GBAppendixE1ConnectionHint: Equatable, Hashable, Sendable {
    public static let vendorExtensionPrefix = "v1."
    public static let vendorDIDLength = 8

    public enum AddressType: UInt8, Sendable {
        case ipv4 = 1
        case hostname = 2
    }

    public var vendorDID: Data
    public var host: String
    public var port: UInt16
    public var addressType: AddressType

    public init(vendorDID: Data, host: String, port: UInt16) throws {
        guard vendorDID.count == Self.vendorDIDLength else {
            throw GBDeviceQRCodeError.invalidField(field: "m", reason: "vendor DID suffix must be 8 bytes")
        }
        try GBDeviceQRCode.validateHost(host)
        guard port != 0 else {
            throw GBDeviceQRCodeError.invalidField(field: "m", reason: "UDP port must be in 1...65535")
        }
        self.vendorDID = vendorDID
        self.host = host
        self.port = port
        if Self.parseIPv4(host) != nil {
            self.addressType = .ipv4
        } else {
            self.addressType = .hostname
        }
    }

    public func encodedString() throws -> String {
        var data = Data()
        data.append(vendorDID)
        let addressBytes: Data
        switch addressType {
        case .ipv4:
            guard let bytes = Self.parseIPv4(host) else {
                throw GBDeviceQRCodeError.invalidField(field: "m", reason: "host is not a valid IPv4 address")
            }
            addressBytes = Data(bytes)
        case .hostname:
            addressBytes = Data(host.utf8)
        }
        guard (1...255).contains(addressBytes.count) else {
            throw GBDeviceQRCodeError.invalidField(field: "m", reason: "host is too long")
        }
        data.append(addressType.rawValue)
        data.append(UInt8(addressBytes.count))
        data.append(addressBytes)
        data.appendBE(port)
        let encoded = try GBAppendixE1.base64URLEncode(data)
        return Self.vendorExtensionPrefix + encoded
    }

    public static func decode(_ value: String) throws -> GBAppendixE1ConnectionHint {
        guard value.hasPrefix(vendorExtensionPrefix) else {
            throw GBDeviceQRCodeError.invalidField(field: "m", reason: "unsupported vendor extension")
        }
        let encoded = String(value.dropFirst(vendorExtensionPrefix.count))
        let data = try GBAppendixE1.base64URLDecode(encoded, field: "m")
        let bytes = [UInt8](data)
        guard bytes.count >= vendorDIDLength + 1 + 1 + 2 else {
            throw GBDeviceQRCodeError.invalidField(field: "m", reason: "vendor extension is truncated")
        }
        let vendorDID = Data(bytes[0..<vendorDIDLength])
        let typeOffset = vendorDIDLength
        let lengthOffset = typeOffset + 1
        guard let type = AddressType(rawValue: bytes[typeOffset]) else {
            throw GBDeviceQRCodeError.invalidField(field: "m", reason: "unknown address type")
        }
        let addressLength = Int(bytes[lengthOffset])
        let addressOffset = lengthOffset + 1
        guard bytes.count == addressOffset + addressLength + 2 else {
            throw GBDeviceQRCodeError.invalidField(field: "m", reason: "invalid address length")
        }
        let addressBytes = Data(bytes[addressOffset..<(addressOffset + addressLength)])
        let portOffset = addressOffset + addressLength
        let port = (UInt16(bytes[portOffset]) << 8) | UInt16(bytes[portOffset + 1])
        guard port != 0 else {
            throw GBDeviceQRCodeError.invalidField(field: "m", reason: "UDP port must be in 1...65535")
        }
        let host: String
        switch type {
        case .ipv4:
            guard addressLength == 4 else {
                throw GBDeviceQRCodeError.invalidField(field: "m", reason: "IPv4 address must be 4 bytes")
            }
            host = "\(addressBytes[addressBytes.startIndex]).\(addressBytes[addressBytes.startIndex + 1]).\(addressBytes[addressBytes.startIndex + 2]).\(addressBytes[addressBytes.startIndex + 3])"
        case .hostname:
            guard let decoded = String(data: addressBytes, encoding: .utf8), !decoded.isEmpty else {
                throw GBDeviceQRCodeError.invalidField(field: "m", reason: "hostname is not valid UTF-8")
            }
            host = decoded
        }
        return try GBAppendixE1ConnectionHint(vendorDID: vendorDID, host: host, port: port)
    }

    private static func parseIPv4(_ host: String) -> [UInt8]? {
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var result: [UInt8] = []
        result.reserveCapacity(4)
        for part in parts {
            guard !part.isEmpty, part.count <= 3,
                  part.unicodeScalars.allSatisfy({ (0x30...0x39).contains($0.value) }) else {
                return nil
            }
            if part.count > 1 && part.first == "0" { return nil }
            guard let value = Int(part), (0...255).contains(value) else { return nil }
            result.append(UInt8(value))
        }
        return result
    }
}

/// Parsed Appendix E.1 product association QR code (`gb` + optional `m`),
/// independent of the LAN connection hint.
public struct GBAppendixE1QRCode: Equatable, Hashable, Sendable {
    public var payload: GBAppendixE1Payload
    /// Raw optional `m` parameter.
    public var vendorExtension: String?
    /// Decoded LAN connection hint when `m` uses this implementation's `v1.`
    /// vendor extension format.
    public var connectionHint: GBAppendixE1ConnectionHint?

    public init(payload: GBAppendixE1Payload, vendorExtension: String? = nil) throws {
        if let vendorExtension {
            guard GBAppendixE1.isUnreservedVendorExtension(vendorExtension) else {
                throw GBDeviceQRCodeError.invalidField(field: "m", reason: "must contain only RFC 3986 unreserved characters")
            }
        }
        self.payload = payload
        self.vendorExtension = vendorExtension
        if let vendorExtension, vendorExtension.hasPrefix(GBAppendixE1ConnectionHint.vendorExtensionPrefix) {
            self.connectionHint = try GBAppendixE1ConnectionHint.decode(vendorExtension)
        } else {
            self.connectionHint = nil
        }
    }

    /// Full 11-byte DID when `m` carries the 8-byte vendor-defined suffix.
    public var did: Data? {
        guard let connectionHint else { return nil }
        return payload.vendorID + connectionHint.vendorDID
    }

    /// Parses either a standalone `gb=...&m=...` parameter string or an HTTPS
    /// URI whose fragment contains `gb=...&m=...`.
    public static func parse(_ text: String) throws -> GBAppendixE1QRCode {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw GBDeviceQRCodeError.malformedPayload
        }
        guard trimmed.unicodeScalars.allSatisfy({ $0.isASCII }) else {
            throw GBDeviceQRCodeError.invalidField(field: "payload", reason: "must use single-byte ASCII characters")
        }
        guard trimmed.count <= GBAppendixE1.maxEncodedLength else {
            throw GBDeviceQRCodeError.invalidField(field: "payload", reason: "encoded QR code must not exceed 128 characters")
        }

        let parameterText: String
        if trimmed.lowercased().hasPrefix("https://") {
            guard let hashIndex = trimmed.firstIndex(of: "#") else {
                throw GBDeviceQRCodeError.malformedPayload
            }
            let base = String(trimmed[..<hashIndex])
            let fragment = String(trimmed[trimmed.index(after: hashIndex)...])
            guard !fragment.isEmpty, !fragment.contains("#") else {
                throw GBDeviceQRCodeError.malformedPayload
            }
            guard let components = URLComponents(string: base),
                  components.scheme?.lowercased() == "https" else {
                throw GBDeviceQRCodeError.unsupportedScheme("https")
            }
            guard let host = components.host, !host.isEmpty else {
                throw GBDeviceQRCodeError.malformedPayload
            }
            guard components.user == nil, components.password == nil, components.fragment == nil else {
                throw GBDeviceQRCodeError.malformedPayload
            }
            parameterText = fragment
        } else if let schemeRange = trimmed.range(of: "://") {
            let scheme = String(trimmed[..<schemeRange.lowerBound])
            throw GBDeviceQRCodeError.unsupportedScheme(scheme)
        } else {
            guard !trimmed.hasPrefix("?") else {
                throw GBDeviceQRCodeError.malformedPayload
            }
            parameterText = trimmed
        }

        let parameters = try parseParameters(parameterText)
        let payload = try GBAppendixE1Payload.decodeBase64URL(parameters.gb)
        return try GBAppendixE1QRCode(payload: payload, vendorExtension: parameters.m)
    }

    public func encodedString(httpsBaseURL: URL? = nil) throws -> String {
        let gb = try payload.encodedBase64URL()
        var query = "gb=\(gb)"
        if let vendorExtension {
            guard GBAppendixE1.isUnreservedVendorExtension(vendorExtension) else {
                throw GBDeviceQRCodeError.invalidField(field: "m", reason: "must contain only RFC 3986 unreserved characters")
            }
            query += "&m=\(vendorExtension)"
        }
        let output: String
        if let httpsBaseURL {
            guard httpsBaseURL.scheme?.lowercased() == "https",
                  let host = httpsBaseURL.host, !host.isEmpty,
                  httpsBaseURL.fragment == nil else {
                throw GBDeviceQRCodeError.invalidField(
                    field: "https",
                    reason: "must be a valid https URL without a fragment"
                )
            }
            output = httpsBaseURL.absoluteString + "#" + query
        } else {
            output = query
        }
        guard output.unicodeScalars.allSatisfy({ $0.isASCII }) else {
            throw GBDeviceQRCodeError.invalidField(field: "payload", reason: "must use single-byte ASCII characters")
        }
        guard output.count <= GBAppendixE1.maxEncodedLength else {
            throw GBDeviceQRCodeError.invalidField(field: "payload", reason: "encoded QR code must not exceed 128 characters")
        }
        return output
    }

    private static func parseParameters(_ text: String) throws -> (gb: String, m: String?) {
        guard !text.isEmpty else {
            throw GBDeviceQRCodeError.missingField("gb")
        }
        let parts = text.split(separator: "&", omittingEmptySubsequences: false).map(String.init)
        var gb: String?
        var m: String?
        var keys: [String] = []
        for part in parts {
            guard !part.isEmpty else {
                throw GBDeviceQRCodeError.malformedPayload
            }
            guard let equals = part.firstIndex(of: "=") else {
                throw GBDeviceQRCodeError.invalidField(field: "payload", reason: "parameters must use key=value")
            }
            let key = String(part[..<equals])
            let value = String(part[part.index(after: equals)...])
            guard !key.isEmpty else {
                throw GBDeviceQRCodeError.malformedPayload
            }
            if keys.contains(key) {
                throw GBDeviceQRCodeError.duplicateField(key)
            }
            switch key {
            case "gb":
                guard !value.isEmpty else {
                    throw GBDeviceQRCodeError.invalidField(field: "gb", reason: "must not be empty")
                }
                gb = value
            case "m":
                guard !value.isEmpty, GBAppendixE1.isUnreservedVendorExtension(value) else {
                    throw GBDeviceQRCodeError.invalidField(
                        field: "m",
                        reason: "must contain only RFC 3986 unreserved characters"
                    )
                }
                m = value
            default:
                throw GBDeviceQRCodeError.invalidField(field: key, reason: "unexpected parameter")
            }
            keys.append(key)
        }
        guard keys.first == "gb" else {
            if gb == nil { throw GBDeviceQRCodeError.missingField("gb") }
            throw GBDeviceQRCodeError.invalidField(field: "payload", reason: "gb parameter must precede m")
        }
        guard keys.count <= 2 else {
            throw GBDeviceQRCodeError.invalidField(field: "payload", reason: "too many parameters")
        }
        guard let gb else {
            throw GBDeviceQRCodeError.missingField("gb")
        }
        return (gb, m)
    }
}
