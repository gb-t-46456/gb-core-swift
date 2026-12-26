import Foundation
import GBCodec

/// NetConfigReq TLV8 tags (Part 1 §8.10.2).
public enum GBNetConfigTag: UInt8, Sendable {
    case ssid = 0x01
    case password = 0x02
    case country = 0x03
    case bssid = 0x04
    case channel = 0x05
    case vendorData = 0x0F
}

public enum GBNetConfigError: Error, Equatable, Sendable {
    case invalidSSIDLength(Int)
    case invalidPasswordLength(Int)
    case invalidCountry(String)
    case invalidBSSIDLength(Int)
    case invalidVendorDataLength(Int)
    case malformedRequest(String)
    case malformedResponse(String)
    case malformedResult(String)
}

extension GBNetConfigError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .invalidSSIDLength(let count):
            return "NetConfig SSID must be 1...32 bytes (got \(count))"
        case .invalidPasswordLength(let count):
            return "NetConfig password must be 8...64 bytes (got \(count))"
        case .invalidCountry(let value):
            return "NetConfig country must be 2 uppercase ASCII letters (got '\(value)')"
        case .invalidBSSIDLength(let count):
            return "NetConfig BSSID must be 6 bytes (got \(count))"
        case .invalidVendorDataLength(let count):
            return "NetConfig VendorData must be at most 255 bytes (got \(count))"
        case .malformedRequest(let reason):
            return "Malformed NetConfigReq: \(reason)"
        case .malformedResponse(let reason):
            return "Malformed NetConfigResp: \(reason)"
        case .malformedResult(let reason):
            return "Malformed NetConfigResult: \(reason)"
        }
    }
}

public enum GBNetConfigLimits {
    public static let ssidMinLength = 1
    public static let ssidMaxLength = 32
    public static let passwordMinLength = 8
    public static let passwordMaxLength = 64
    public static let countryLength = 2
    public static let bssidLength = 6
    public static let channelLength = 2
    public static let vendorDataMaxLength = 255
}

/// NetConfigReq (0x4F) payload: TLV8-encoded Wi-Fi credentials and hints.
public struct GBNetConfigRequest: Equatable, Sendable {
    public var ssid: Data
    public var password: Data
    /// Optional ISO 3166-1 alpha-2 country code (2 uppercase ASCII letters).
    public var country: String?
    /// Optional AP BSSID (6 bytes).
    public var bssid: Data?
    /// Optional AP channel (host-order; encoded little-endian).
    public var channel: UInt16?
    /// Optional vendor-specific data (last occurrence wins when decoding).
    public var vendorData: Data?

    public init(
        ssid: Data,
        password: Data,
        country: String? = nil,
        bssid: Data? = nil,
        channel: UInt16? = nil,
        vendorData: Data? = nil
    ) {
        self.ssid = ssid
        self.password = password
        self.country = country
        self.bssid = bssid
        self.channel = channel
        self.vendorData = vendorData
    }

    /// Convenience initializer converting strings as UTF-8 bytes.
    public init(
        ssid: String,
        password: String,
        country: String? = nil,
        bssid: Data? = nil,
        channel: UInt16? = nil,
        vendorData: Data? = nil
    ) {
        self.init(
            ssid: Data(ssid.utf8),
            password: Data(password.utf8),
            country: country,
            bssid: bssid,
            channel: channel,
            vendorData: vendorData
        )
    }

    public var ssidString: String {
        String(decoding: ssid, as: UTF8.self)
    }

    /// Decodes a NetConfigReq payload with the same strictness as the C
    /// device stack: required fields must appear exactly once and be valid;
    /// malformed optional fields and unknown tags are ignored; truncated or
    /// malformed TLV structures fail.
    public static func decode(_ data: Data) throws -> GBNetConfigRequest {
        let bytes = [UInt8](data)
        var ssid: Data?
        var password: Data?
        var country: String?
        var bssid: Data?
        var channel: UInt16?
        var vendor: Data?
        var offset = 0
        while offset < bytes.count {
            guard bytes.count - offset >= 2 else {
                throw GBNetConfigError.malformedRequest("truncated TLV header at offset \(offset)")
            }
            let tag = bytes[offset]
            let fieldLength = Int(bytes[offset + 1])
            offset += 2
            guard fieldLength <= bytes.count - offset else {
                throw GBNetConfigError.malformedRequest("TLV length \(fieldLength) exceeds remaining bytes")
            }
            let value = Data(bytes[offset..<(offset + fieldLength)])
            offset += fieldLength
            switch tag {
            case GBNetConfigTag.ssid.rawValue:
                guard fieldLength >= GBNetConfigLimits.ssidMinLength,
                      fieldLength <= GBNetConfigLimits.ssidMaxLength,
                      ssid == nil
                else {
                    throw GBNetConfigError.malformedRequest("invalid or duplicate SSID")
                }
                ssid = value
            case GBNetConfigTag.password.rawValue:
                guard fieldLength >= GBNetConfigLimits.passwordMinLength,
                      fieldLength <= GBNetConfigLimits.passwordMaxLength,
                      password == nil
                else {
                    throw GBNetConfigError.malformedRequest("invalid or duplicate Password")
                }
                password = value
            case GBNetConfigTag.country.rawValue:
                if fieldLength == GBNetConfigLimits.countryLength,
                   value.allSatisfy({ $0 >= 0x41 && $0 <= 0x5A }) {
                    country = String(decoding: value, as: UTF8.self)
                }
            case GBNetConfigTag.bssid.rawValue:
                if fieldLength == GBNetConfigLimits.bssidLength {
                    bssid = value
                }
            case GBNetConfigTag.channel.rawValue:
                if fieldLength == GBNetConfigLimits.channelLength {
                    channel = UInt16(value[value.startIndex])
                        | (UInt16(value[value.startIndex + 1]) << 8)
                }
            case GBNetConfigTag.vendorData.rawValue:
                vendor = value
            default:
                break
            }
        }
        guard let ssid else {
            throw GBNetConfigError.malformedRequest("missing SSID")
        }
        guard let password else {
            throw GBNetConfigError.malformedRequest("missing Password")
        }
        return GBNetConfigRequest(
            ssid: ssid,
            password: password,
            country: country,
            bssid: bssid,
            channel: channel,
            vendorData: vendor
        )
    }

    /// Encodes the request as TLV8 bytes in tag order (SSID, Password, then
    /// optional Country/BSSID/Channel/VendorData).
    public func encode() throws -> Data {
        guard ssid.count >= GBNetConfigLimits.ssidMinLength,
              ssid.count <= GBNetConfigLimits.ssidMaxLength
        else {
            throw GBNetConfigError.invalidSSIDLength(ssid.count)
        }
        guard password.count >= GBNetConfigLimits.passwordMinLength,
              password.count <= GBNetConfigLimits.passwordMaxLength
        else {
            throw GBNetConfigError.invalidPasswordLength(password.count)
        }
        var out = Data()
        try appendField(&out, tag: .ssid, value: ssid)
        try appendField(&out, tag: .password, value: password)
        if let country {
            let countryBytes = Array(country.utf8)
            guard countryBytes.count == GBNetConfigLimits.countryLength,
                  countryBytes.allSatisfy({ $0 >= 0x41 && $0 <= 0x5A })
            else {
                throw GBNetConfigError.invalidCountry(country)
            }
            try appendField(&out, tag: .country, value: Data(countryBytes))
        }
        if let bssid {
            guard bssid.count == GBNetConfigLimits.bssidLength else {
                throw GBNetConfigError.invalidBSSIDLength(bssid.count)
            }
            try appendField(&out, tag: .bssid, value: bssid)
        }
        if let channel {
            var encoded = Data()
            encoded.appendLE(channel)
            try appendField(&out, tag: .channel, value: encoded)
        }
        if let vendorData {
            guard vendorData.count <= GBNetConfigLimits.vendorDataMaxLength else {
                throw GBNetConfigError.invalidVendorDataLength(vendorData.count)
            }
            try appendField(&out, tag: .vendorData, value: vendorData)
        }
        return out
    }

    private func appendField(_ out: inout Data, tag: GBNetConfigTag, value: Data) throws {
        guard value.count <= Int(UInt8.max) else {
            throw GBNetConfigError.malformedRequest("TLV field length \(value.count) exceeds 255")
        }
        out.append(tag.rawValue)
        out.append(UInt8(value.count))
        out.append(value)
    }
}

/// NetConfigResp (0x50) payload: `[RetCode, StatusReport]`.
public struct GBNetConfigResponse: Equatable, Sendable {
    public var retCode: UInt8
    /// 1: device reports status via NetConfigResult (0x51) over the same
    /// encrypted BLE/SLE session; 0: controller disconnects and confirms via
    /// LAN mDNS.
    public var statusReport: Bool

    public init(retCode: UInt8, statusReport: Bool) {
        self.retCode = retCode
        self.statusReport = statusReport
    }

    public init(retCode: GBNetConfigRetCode, statusReport: Bool) {
        self.init(retCode: retCode.rawValue, statusReport: statusReport)
    }

    public var code: GBNetConfigRetCode? {
        GBNetConfigRetCode(rawValue: retCode)
    }

    public var isSuccess: Bool {
        retCode == GBNetConfigRetCode.success.rawValue
    }

    public func encode() -> Data {
        Data([retCode, statusReport ? 1 : 0])
    }

    public static func decode(_ data: Data) throws -> GBNetConfigResponse {
        guard data.count == 2 else {
            throw GBNetConfigError.malformedResponse("length \(data.count), expected 2")
        }
        let bytes = [UInt8](data)
        guard bytes[1] == 0 || bytes[1] == 1 else {
            throw GBNetConfigError.malformedResponse("StatusReport \(bytes[1]) must be 0 or 1")
        }
        return GBNetConfigResponse(retCode: bytes[0], statusReport: bytes[1] == 1)
    }
}

/// NetConfigResult (0x51) payload: a single StatusCode byte. Success is 0;
/// non-zero uses the NetConfig RetCode values.
public struct GBNetConfigResult: Equatable, Sendable {
    public var statusCode: UInt8

    public init(statusCode: UInt8) {
        self.statusCode = statusCode
    }

    public init(statusCode: GBNetConfigRetCode) {
        self.init(statusCode: statusCode.rawValue)
    }

    public var code: GBNetConfigRetCode? {
        GBNetConfigRetCode(rawValue: statusCode)
    }

    public var isSuccess: Bool {
        statusCode == GBNetConfigRetCode.success.rawValue
    }

    public func encode() -> Data {
        Data([statusCode])
    }

    public static func decode(_ data: Data) throws -> GBNetConfigResult {
        guard data.count == 1 else {
            throw GBNetConfigError.malformedResult("length \(data.count), expected 1")
        }
        return GBNetConfigResult(statusCode: data[data.startIndex])
    }
}
