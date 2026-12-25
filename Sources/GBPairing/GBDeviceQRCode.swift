import Foundation
import GBCodec
import GBModel
import GBTransport
import GBStack

/// Errors thrown while validating, encoding or parsing a GB device pairing QR code.
public enum GBDeviceQRCodeError: Error, Equatable, Sendable {
    case malformedPayload
    case unsupportedScheme(String)
    case unsupportedAction(String)
    case unsupportedVersion(String)
    case missingField(String)
    case duplicateField(String)
    case invalidField(field: String, reason: String)
}

extension GBDeviceQRCodeError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .malformedPayload:
            return "Malformed GB pairing QR payload"
        case .unsupportedScheme(let scheme):
            return "Unsupported QR scheme '\(scheme)'"
        case .unsupportedAction(let action):
            return "Unsupported QR action '\(action)'"
        case .unsupportedVersion(let version):
            return "Unsupported QR format version '\(version)'"
        case .missingField(let field):
            return "Missing QR field '\(field)'"
        case .duplicateField(let field):
            return "Duplicate QR field '\(field)'"
        case .invalidField(let field, let reason):
            return "Invalid QR field '\(field)': \(reason)"
        }
    }
}

/// Pairing QR payload for adding a GB device from a controller (for example an
/// iPhone inspector scanning the QR code shown by the macOS device simulator).
///
/// Canonical URI layout (minimal pairing set):
///
///     gb://?did=<22hex>&host=<ip-or-host>&port=<udp>&psrc=<2hex>
///       &ps=<11-digits>&name=<urlencoded>
///
/// `ps` is omitted for No-OOB (`psrc=ff`); `name` is optional. Model, category,
/// capability and type metadata are intentionally not carried in the QR code;
/// the controller reads product info from the device after connecting.
///
/// Legacy `gb-t-46456://add?v=1|2` payloads are still accepted by `parse(_:)`
/// for compatibility, but `encodedString()` always emits the canonical
/// `gb://` layout.
/// See `doc/PAIRING_QR.md` in the core repository for the full specification.
public struct GBDeviceQRCode: Equatable, Hashable, Sendable {
    public static let scheme = "gb"
    /// Legacy v1/v2 QR payload scheme.
    public static let legacyScheme = "gb-t-46456"
    /// Legacy action host used by `legacyScheme`.
    public static let action = "add"
    /// Legacy v1 payloads carried extra metadata fields. They are parsed but
    /// never emitted by `encodedString()`.
    public static let legacyVersion = 1
    /// Legacy v2 payloads carried the minimal pairing set under `legacyScheme`.
    /// They are parsed but never emitted by `encodedString()`.
    public static let legacyMinimalVersion = 2

    /// Device DID, exactly 11 bytes.
    public var did: Data
    /// Device LAN host or IP address of its UDP endpoint.
    public var host: String
    /// Device UDP port.
    public var port: UInt16
    /// Pairing passcode. Empty for No-OOB, otherwise 11 ASCII digits.
    public var passcode: String
    /// Passcode source reported during association.
    public var passcodeSource: GBPasscodeSource
    /// Optional human-readable device name.
    public var name: String?
    /// Legacy v1 metadata: device capability bitmask (`GBDeviceCapability`).
    public var capability: UInt16?
    /// Legacy v1 metadata: category ID, two ASCII alphanumeric characters.
    public var categoryID: String?
    /// Legacy v1 metadata: category code, exactly 3 bytes.
    public var categoryCode: Data?
    /// Legacy v1 metadata: model ID, 1...64 bytes.
    public var modelID: Data?
    /// Legacy v1 metadata: product info query ID, 1...64 printable ASCII chars.
    public var productInfoQueryID: String?
    /// Legacy v1 metadata: device type URN (`urn:gb-t-46456:device:...`).
    public var typeURN: String?

    public init(
        did: Data,
        host: String,
        port: UInt16,
        passcode: String,
        passcodeSource: GBPasscodeSource,
        capability: UInt16? = nil,
        categoryID: String? = nil,
        categoryCode: Data? = nil,
        modelID: Data? = nil,
        productInfoQueryID: String? = nil,
        name: String? = nil,
        typeURN: String? = nil
    ) throws {
        self.did = did
        self.host = host
        self.port = port
        self.passcode = passcode
        self.passcodeSource = passcodeSource
        self.capability = capability
        self.categoryID = categoryID
        self.categoryCode = categoryCode
        self.modelID = modelID
        self.productInfoQueryID = productInfoQueryID
        self.name = name
        self.typeURN = typeURN
        try validate()
    }

    /// Builds a minimal QR payload from a device configuration using the
    /// simulator's effective passcode for the selected source.
    public init(
        configuration: GBDeviceConfiguration,
        host: String,
        port: UInt16,
        passcodeSource: GBPasscodeSource? = nil
    ) throws {
        let source = passcodeSource ?? Self.preferredPasscodeSource(for: configuration)
        let passcodeData: Data
        switch source {
        case .noOOB:
            passcodeData = Data()
        case .productDynamicPIN, .configDynamicPIN, .scanConfigQR:
            passcodeData = configuration.dynamicPasscode ?? configuration.staticPasscode
        default:
            passcodeData = configuration.staticPasscode
        }
        guard let passcode = String(data: passcodeData, encoding: .utf8) else {
            throw GBDeviceQRCodeError.invalidField(field: "ps", reason: "passcode is not valid UTF-8")
        }
        let trimmedName = configuration.name.trimmingCharacters(in: .whitespacesAndNewlines)
        try self.init(
            did: configuration.did,
            host: host,
            port: port,
            passcode: passcode,
            passcodeSource: source,
            name: trimmedName.isEmpty ? nil : trimmedName
        )
    }

    /// Selects the passcode source the simulator should advertise for a device,
    /// matching how `GBDeviceServer` resolves passcodes for each source.
    public static func preferredPasscodeSource(for configuration: GBDeviceConfiguration) -> GBPasscodeSource {
        if configuration.isNoOOBDevice { return .noOOB }
        let capability = configuration.capability
        let hasDynamic = !(configuration.dynamicPasscode ?? Data()).isEmpty
        if hasDynamic {
            if capability & GBDeviceCapability.configPIN != 0 { return .configDynamicPIN }
            if capability & GBDeviceCapability.productPIN != 0 { return .productDynamicPIN }
        }
        if capability & GBDeviceCapability.staticPasscode != 0 { return .staticPasscode }
        if capability & GBDeviceCapability.configPIN != 0 { return .configDynamicPIN }
        if capability & GBDeviceCapability.productPIN != 0 { return .productDynamicPIN }
        if capability & GBDeviceCapability.configScansProductQR != 0 { return .scanProductQR }
        if capability & GBDeviceCapability.productScansConfigQR != 0 { return .scanConfigQR }
        if capability & GBDeviceCapability.nfc != 0 { return .nfc }
        return .staticPasscode
    }

    // MARK: Encoding

    /// Validates all fields and returns the canonical `gb://?...` URI.
    public func encodedString() throws -> String {
        try validate()
        var items: [URLQueryItem] = [
            URLQueryItem(name: "did", value: did.hexString),
            URLQueryItem(name: "host", value: host),
            URLQueryItem(name: "port", value: String(port)),
            URLQueryItem(name: "psrc", value: String(format: "%02x", passcodeSource.rawValue)),
        ]
        if passcodeSource != .noOOB {
            items.append(URLQueryItem(name: "ps", value: passcode))
        }
        if let name {
            items.append(URLQueryItem(name: "name", value: name))
        }
        var components = URLComponents()
        components.scheme = Self.scheme
        components.host = ""
        components.queryItems = items
        guard let encoded = components.string else {
            throw GBDeviceQRCodeError.invalidField(field: "payload", reason: "could not encode URI")
        }
        return encoded
    }

    // MARK: Parsing

    /// Parses and validates a pairing QR payload. Leading/trailing whitespace is
    /// ignored; all other syntax is checked strictly.
    public static func parse(_ payload: String) throws -> GBDeviceQRCode {
        let trimmed = payload.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let components = URLComponents(string: trimmed) else {
            throw GBDeviceQRCodeError.malformedPayload
        }
        guard let scheme = components.scheme else {
            throw GBDeviceQRCodeError.malformedPayload
        }
        let loweredScheme = scheme.lowercased()
        guard loweredScheme == Self.scheme || loweredScheme == Self.legacyScheme else {
            throw GBDeviceQRCodeError.unsupportedScheme(scheme)
        }
        guard components.user == nil, components.password == nil, components.port == nil else {
            throw GBDeviceQRCodeError.malformedPayload
        }
        guard components.path.isEmpty || components.path == "/" else {
            throw GBDeviceQRCodeError.malformedPayload
        }
        guard components.fragment == nil else {
            throw GBDeviceQRCodeError.malformedPayload
        }

        if loweredScheme == Self.scheme {
            return try parseMinimal(components: components)
        }
        return try parseLegacy(components: components)
    }

    private static func parseMinimal(components: URLComponents) throws -> GBDeviceQRCode {
        // Canonical `gb://?...` has an empty authority. Reject non-empty hosts
        // so `gb://add?...` cannot silently drift back into an action-based URI.
        guard components.host == nil || components.host == "" else {
            throw GBDeviceQRCodeError.malformedPayload
        }
        let fields = try queryFields(from: components)
        let minimal = try parseMinimalFields(from: fields)
        return try GBDeviceQRCode(
            did: minimal.did,
            host: minimal.host,
            port: minimal.port,
            passcode: minimal.passcode,
            passcodeSource: minimal.passcodeSource,
            name: minimal.name
        )
    }

    private static func parseLegacy(components: URLComponents) throws -> GBDeviceQRCode {
        guard let hostAction = components.host else {
            throw GBDeviceQRCodeError.malformedPayload
        }
        guard hostAction.lowercased() == Self.action else {
            throw GBDeviceQRCodeError.unsupportedAction(hostAction)
        }
        let fields = try queryFields(from: components)
        let version = try requiredField("v", in: fields)
        guard version == String(Self.legacyMinimalVersion) || version == String(Self.legacyVersion) else {
            throw GBDeviceQRCodeError.unsupportedVersion(version)
        }
        let minimal = try parseMinimalFields(from: fields)

        if version == String(Self.legacyVersion) {
            let capabilityString = try requiredField("cap", in: fields)
            guard capabilityString.count == 4, let capability = UInt16(capabilityString, radix: 16) else {
                throw GBDeviceQRCodeError.invalidField(field: "cap", reason: "must be 4 hex digits")
            }
            let categoryID = try requiredField("cat", in: fields)
            let categoryCode = try parseHex(try requiredField("catcode", in: fields), field: "catcode", exactBytes: 3)
            let modelID = try parseHex(try requiredField("model", in: fields), field: "model", minBytes: 1, maxBytes: 64)
            let productInfoQueryID = try requiredField("piq", in: fields)
            let typeURN = fields["type"]
            return try GBDeviceQRCode(
                did: minimal.did,
                host: minimal.host,
                port: minimal.port,
                passcode: minimal.passcode,
                passcodeSource: minimal.passcodeSource,
                capability: capability,
                categoryID: categoryID,
                categoryCode: categoryCode,
                modelID: modelID,
                productInfoQueryID: productInfoQueryID,
                name: minimal.name,
                typeURN: typeURN
            )
        }

        return try GBDeviceQRCode(
            did: minimal.did,
            host: minimal.host,
            port: minimal.port,
            passcode: minimal.passcode,
            passcodeSource: minimal.passcodeSource,
            name: minimal.name
        )
    }

    private static func queryFields(from components: URLComponents) throws -> [String: String] {
        var fields: [String: String] = [:]
        for item in components.queryItems ?? [] {
            if fields[item.name] != nil {
                throw GBDeviceQRCodeError.duplicateField(item.name)
            }
            fields[item.name] = item.value ?? ""
        }
        return fields
    }

    private static func requiredField(_ key: String, in fields: [String: String]) throws -> String {
        guard let value = fields[key] else {
            throw GBDeviceQRCodeError.missingField(key)
        }
        return value
    }

    private struct MinimalFields {
        let did: Data
        let host: String
        let port: UInt16
        let passcode: String
        let passcodeSource: GBPasscodeSource
        let name: String?
    }

    private static func parseMinimalFields(from fields: [String: String]) throws -> MinimalFields {
        let did = try parseHex(try requiredField("did", in: fields), field: "did", exactBytes: 11)
        let host = try requiredField("host", in: fields)
        let portString = try requiredField("port", in: fields)
        guard let port = parsePort(portString), port != 0 else {
            throw GBDeviceQRCodeError.invalidField(field: "port", reason: "must be a decimal integer in 1...65535")
        }
        let sourceString = try requiredField("psrc", in: fields)
        guard sourceString.count == 2,
              let sourceRaw = parseStrictHexByte(sourceString),
              let source = GBPasscodeSource(rawValue: sourceRaw) else {
            throw GBDeviceQRCodeError.invalidField(field: "psrc", reason: "unknown passcode source")
        }

        let passcode: String
        if source == .noOOB {
            if let supplied = fields["ps"], !supplied.isEmpty {
                throw GBDeviceQRCodeError.invalidField(field: "ps", reason: "must be omitted for No-OOB")
            }
            passcode = ""
        } else {
            let supplied = try requiredField("ps", in: fields)
            guard isValidPasscode(supplied) else {
                throw GBDeviceQRCodeError.invalidField(field: "ps", reason: "must be 11 ASCII digits")
            }
            passcode = supplied
        }

        return MinimalFields(
            did: did,
            host: host,
            port: port,
            passcode: passcode,
            passcodeSource: source,
            name: fields["name"]
        )
    }

    // MARK: Validation

    /// Checks all field invariants, throwing `GBDeviceQRCodeError` on the first
    /// violation.
    public func validate() throws {
        guard did.count == 11 else {
            throw GBDeviceQRCodeError.invalidField(field: "did", reason: "must be 11 bytes")
        }
        try Self.validateHost(host)
        guard port != 0 else {
            throw GBDeviceQRCodeError.invalidField(field: "port", reason: "must be in 1...65535")
        }
        switch passcodeSource {
        case .noOOB:
            guard passcode.isEmpty else {
                throw GBDeviceQRCodeError.invalidField(field: "ps", reason: "must be empty for No-OOB")
            }
        default:
            guard Self.isValidPasscode(passcode) else {
                throw GBDeviceQRCodeError.invalidField(field: "ps", reason: "must be 11 ASCII digits")
            }
        }
        if let categoryID {
            try Self.validateCategoryID(categoryID)
        }
        if let categoryCode {
            guard categoryCode.count == 3 else {
                throw GBDeviceQRCodeError.invalidField(field: "catcode", reason: "must be 3 bytes")
            }
        }
        if let modelID {
            guard (1...64).contains(modelID.count) else {
                throw GBDeviceQRCodeError.invalidField(field: "model", reason: "must be 1...64 bytes")
            }
        }
        if let productInfoQueryID {
            try Self.validatePrintableASCII(productInfoQueryID, field: "piq", maxLength: 64)
        }
        if let name {
            guard !name.isEmpty, name.count <= 128 else {
                throw GBDeviceQRCodeError.invalidField(field: "name", reason: "must be 1...128 characters")
            }
            guard !name.unicodeScalars.contains(where: { $0.properties.generalCategory == .control }) else {
                throw GBDeviceQRCodeError.invalidField(field: "name", reason: "must not contain control characters")
            }
            guard name == name.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty else {
                throw GBDeviceQRCodeError.invalidField(field: "name", reason: "must not have leading/trailing whitespace")
            }
        }
        if let typeURN {
            guard !typeURN.isEmpty, typeURN.count <= 256 else {
                throw GBDeviceQRCodeError.invalidField(field: "type", reason: "must be 1...256 characters")
            }
            guard GBDeviceTypeInfo(urn: typeURN) != nil else {
                throw GBDeviceQRCodeError.invalidField(field: "type", reason: "must be a device type URN")
            }
            guard typeURN == typeURN.trimmingCharacters(in: .whitespacesAndNewlines),
                  !typeURN.unicodeScalars.contains(where: { CharacterSet.whitespacesAndNewlines.contains($0) || $0.properties.generalCategory == .control }) else {
                throw GBDeviceQRCodeError.invalidField(field: "type", reason: "must not contain whitespace or control characters")
            }
        }
    }

    private static func validateHost(_ host: String) throws {
        guard !host.isEmpty, host.count <= 255 else {
            throw GBDeviceQRCodeError.invalidField(field: "host", reason: "must be 1...255 characters")
        }
        guard host == host.trimmingCharacters(in: .whitespacesAndNewlines) else {
            throw GBDeviceQRCodeError.invalidField(field: "host", reason: "must not have leading/trailing whitespace")
        }
        let forbidden = CharacterSet.whitespacesAndNewlines
            .union(.controlCharacters)
            .union(CharacterSet(charactersIn: "/?#@"))
        guard host.unicodeScalars.allSatisfy({ $0.isASCII && !forbidden.contains($0) }) else {
            throw GBDeviceQRCodeError.invalidField(field: "host", reason: "must be an IP address or hostname")
        }
    }

    private static func validateCategoryID(_ value: String) throws {
        let scalars = value.unicodeScalars
        guard scalars.count == 2, scalars.allSatisfy({ $0.isASCII && (CharacterSet.alphanumerics.contains($0)) }) else {
            throw GBDeviceQRCodeError.invalidField(field: "cat", reason: "must be 2 ASCII alphanumeric characters")
        }
    }

    private static func validatePrintableASCII(_ value: String, field: String, maxLength: Int) throws {
        guard !value.isEmpty, value.count <= maxLength else {
            throw GBDeviceQRCodeError.invalidField(field: field, reason: "must be 1...\(maxLength) characters")
        }
        guard value.unicodeScalars.allSatisfy({ (0x20...0x7E).contains($0.value) }) else {
            throw GBDeviceQRCodeError.invalidField(field: field, reason: "must be printable ASCII")
        }
    }

    private static func isValidPasscode(_ value: String) -> Bool {
        let scalars = value.unicodeScalars
        return scalars.count == 11 && scalars.allSatisfy { (0x30...0x39).contains($0.value) }
    }

    private static func parsePort(_ value: String) -> UInt16? {
        guard !value.isEmpty, value.count <= 5, value.allSatisfy({ $0.isASCII && $0.isNumber }) else {
            return nil
        }
        guard let port = UInt16(value), String(port) == value else { return nil }
        return port
    }

    private static func parseStrictHexByte(_ value: String) -> UInt8? {
        guard value.count == 2, value.unicodeScalars.allSatisfy({ isHexDigit($0) }) else { return nil }
        return UInt8(value, radix: 16)
    }

    private static func isHexDigit(_ scalar: Unicode.Scalar) -> Bool {
        switch scalar.value {
        case 0x30...0x39, 0x41...0x46, 0x61...0x66:
            return true
        default:
            return false
        }
    }

    private static func parseHex(
        _ value: String,
        field: String,
        exactBytes: Int? = nil,
        minBytes: Int? = nil,
        maxBytes: Int? = nil
    ) throws -> Data {
        let scalars = Array(value.unicodeScalars)
        guard !scalars.isEmpty, scalars.count % 2 == 0 else {
            throw GBDeviceQRCodeError.invalidField(field: field, reason: "must be non-empty even-length hex")
        }
        guard scalars.allSatisfy({ isHexDigit($0) }) else {
            throw GBDeviceQRCodeError.invalidField(field: field, reason: "must contain only hex digits")
        }
        let byteCount = scalars.count / 2
        if let exactBytes, byteCount != exactBytes {
            throw GBDeviceQRCodeError.invalidField(field: field, reason: "must be \(exactBytes) bytes")
        }
        if let minBytes, byteCount < minBytes {
            throw GBDeviceQRCodeError.invalidField(field: field, reason: "must be at least \(minBytes) bytes")
        }
        if let maxBytes, byteCount > maxBytes {
            throw GBDeviceQRCodeError.invalidField(field: field, reason: "must be at most \(maxBytes) bytes")
        }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(byteCount)
        var index = 0
        while index < scalars.count {
            let high = hexValue(scalars[index])
            let low = hexValue(scalars[index + 1])
            bytes.append((high << 4) | low)
            index += 2
        }
        return Data(bytes)
    }

    private static func hexValue(_ scalar: Unicode.Scalar) -> UInt8 {
        switch scalar.value {
        case 0x30...0x39: return UInt8(scalar.value - 0x30)
        case 0x41...0x46: return UInt8(scalar.value - 0x41 + 10)
        case 0x61...0x66: return UInt8(scalar.value - 0x61 + 10)
        default: return 0
        }
    }
}
