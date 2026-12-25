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
/// Canonical encoding follows GB/T 46456 Part 1 Appendix E.1:
///
///     gb=<base64url(Table E.1 payload)>&m=<optional vendor extension>
///
/// The optional `m` parameter in this implementation carries the LAN endpoint
/// and full DID in the `v1.<base64url>` vendor extension format described by
/// `GBAppendixE1ConnectionHint`. A standard HTTPS fragment envelope
/// (`https://<host>/<path>#gb=...&m=...`) is also accepted and can be emitted
/// with `encodedString(httpsBaseURL:)`.
///
/// Legacy `gb://?did=...` and `gb-t-46456://add?v=1|2` payloads are still
/// accepted by `parse(_:)` for compatibility, but `encodedString()` always
/// emits the Appendix E.1 format.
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
    /// Passcode source reported during association. Appendix E.1 QR codes use
    /// `.scanProductQR` (0x03).
    public var passcodeSource: GBPasscodeSource
    /// Appendix E.1 metadata: device capability bitmask (`GBDeviceCapability`).
    /// Legacy v1 payloads also carried this field.
    public var capability: UInt16?
    /// Legacy v1 metadata: category ID, two ASCII alphanumeric characters.
    public var categoryID: String?
    /// Legacy v1 metadata: category code, exactly 3 bytes.
    public var categoryCode: Data?
    /// Legacy v1 metadata: model ID, 1...64 bytes.
    public var modelID: Data?
    /// Product info query ID, printable ASCII when representable.
    public var productInfoQueryID: String?
    /// Legacy v1 metadata: device type URN (`urn:gb-t-46456:device:...`).
    public var typeURN: String?
    /// Appendix E.1 payload format version (3-bit Version field).
    public var formatVersion: UInt8?
    /// Appendix E.1 VendorID, exactly 3 bytes (equals the first 3 DID bytes).
    public var vendorID: Data?
    /// Appendix E.1 BrandID, one printable ASCII character.
    public var brandID: String?
    /// Appendix E.1 DescriptionCode, exactly 3 bytes.
    public var descriptionCode: Data?
    /// Appendix E.1 ProductInfoQueryID raw bytes (0...32 bytes).
    public var productInfoQueryIDData: Data?
    /// Appendix E.1 optional manufacturer data (`ManuLen` + `Manu`).
    public var manufacturerData: Data?
    /// Optional `m` vendor extension carried alongside `gb`.
    public var vendorExtension: String?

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
        typeURN: String? = nil,
        formatVersion: UInt8? = nil,
        vendorID: Data? = nil,
        brandID: String? = nil,
        descriptionCode: Data? = nil,
        productInfoQueryIDData: Data? = nil,
        manufacturerData: Data? = nil,
        vendorExtension: String? = nil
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
        self.typeURN = typeURN
        self.formatVersion = formatVersion
        self.vendorID = vendorID
        self.brandID = brandID
        self.descriptionCode = descriptionCode
        self.productInfoQueryIDData = productInfoQueryIDData
        self.manufacturerData = manufacturerData
        self.vendorExtension = vendorExtension
        try validate()
    }

    /// Builds an Appendix E.1 QR payload from a device configuration. E.1 QR
    /// products use the static manual passcode with passcode source 0x03
    /// (`scanProductQR`) and must have capability bits 2 and 5 set. No-OOB
    /// products must not carry an E.1 QR code.
    public init(
        configuration: GBDeviceConfiguration,
        host: String,
        port: UInt16,
        passcodeSource: GBPasscodeSource? = nil
    ) throws {
        let source = passcodeSource ?? .scanProductQR
        guard source == .scanProductQR else {
            throw GBDeviceQRCodeError.invalidField(
                field: "psrc",
                reason: "Appendix E.1 QR uses passcode source 0x03 (scan product QR)"
            )
        }
        guard !configuration.isNoOOBDevice else {
            throw GBDeviceQRCodeError.invalidField(
                field: "capability",
                reason: "No-OOB products must not carry an Appendix E.1 QR code"
            )
        }
        let required = GBAppendixE1Payload.requiredCapabilityBits
        guard configuration.capability & required == required else {
            throw GBDeviceQRCodeError.invalidField(
                field: "capability",
                reason: "E.1 QR products must set capability bits 2 (scan product QR) and 5 (static passcode)"
            )
        }
        guard let passcode = String(data: configuration.staticPasscode, encoding: .utf8),
              GBManualPasscode.isValid(passcode) else {
            throw GBDeviceQRCodeError.invalidField(
                field: "ps",
                reason: "static passcode must be a valid 11-digit E.1.7 manual passcode"
            )
        }
        let vendorID = Data(configuration.did.prefix(GBAppendixE1.vendorIDLength))
        let descriptionCode = Data(configuration.descriptionCode.utf8)
        let queryIDData = Data(configuration.productInfoQueryID.utf8)
        // Validate all E.1 fields up front so construction fails early rather
        // than only when encodedString() is called.
        _ = try GBAppendixE1Payload(
            capability: configuration.capability,
            vendorID: vendorID,
            brandID: configuration.brandID,
            productInfoQueryID: queryIDData,
            descriptionCode: descriptionCode,
            passcode: passcode
        )
        let queryIDString: String? = queryIDData.isEmpty ? nil : configuration.productInfoQueryID
        try self.init(
            did: configuration.did,
            host: host,
            port: port,
            passcode: passcode,
            passcodeSource: .scanProductQR,
            capability: configuration.capability,
            productInfoQueryID: queryIDString,
            formatVersion: GBAppendixE1.currentVersion,
            vendorID: vendorID,
            brandID: configuration.brandID,
            descriptionCode: descriptionCode,
            productInfoQueryIDData: queryIDData
        )
    }

    /// Selects the passcode source a product should advertise. Products that
    /// can carry the Appendix E.1 pairing QR use `.scanProductQR`; otherwise the
    /// legacy preference order is preserved.
    public static func preferredPasscodeSource(for configuration: GBDeviceConfiguration) -> GBPasscodeSource {
        if configuration.isNoOOBDevice { return .noOOB }
        let required = GBAppendixE1Payload.requiredCapabilityBits
        if configuration.capability & required == required {
            return .scanProductQR
        }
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

    /// Validates all fields and returns the canonical Appendix E.1 payload
    /// (`gb=...` or `gb=...&m=...`), or wraps it in an HTTPS fragment envelope
    /// when `httpsBaseURL` is provided.
    public func encodedString(httpsBaseURL: URL? = nil) throws -> String {
        try validate()
        guard passcodeSource != .noOOB else {
            throw GBDeviceQRCodeError.invalidField(
                field: "psrc",
                reason: "No-OOB products must not carry an Appendix E.1 QR code"
            )
        }
        guard GBManualPasscode.isValid(passcode) else {
            throw GBDeviceQRCodeError.invalidField(
                field: "ps",
                reason: "must be a valid 11-digit E.1.7 manual passcode"
            )
        }
        let resolvedVendorID = vendorID ?? Data(did.prefix(GBAppendixE1.vendorIDLength))
        let resolvedBrandID = brandID ?? "0"
        let resolvedDescriptionCode = descriptionCode ?? Data("000".utf8)
        let resolvedQueryIDData: Data
        if let productInfoQueryIDData {
            resolvedQueryIDData = productInfoQueryIDData
        } else if let productInfoQueryID {
            resolvedQueryIDData = Data(productInfoQueryID.utf8)
        } else {
            resolvedQueryIDData = Data()
        }
        let required = GBAppendixE1Payload.requiredCapabilityBits
        let resolvedCapability = (capability ?? GBDeviceCapability.simulatorDefault) | required
        let payload = try GBAppendixE1Payload(
            version: formatVersion ?? GBAppendixE1.currentVersion,
            capability: resolvedCapability,
            vendorID: resolvedVendorID,
            brandID: resolvedBrandID,
            productInfoQueryID: resolvedQueryIDData,
            descriptionCode: resolvedDescriptionCode,
            passcode: passcode,
            manufacturerData: manufacturerData
        )
        let resolvedExtension: String
        if let vendorExtension {
            resolvedExtension = vendorExtension
        } else {
            let hint = try GBAppendixE1ConnectionHint(
                vendorDID: Data(did.suffix(GBAppendixE1ConnectionHint.vendorDIDLength)),
                host: host,
                port: port
            )
            resolvedExtension = try hint.encodedString()
        }
        let e1 = try GBAppendixE1QRCode(payload: payload, vendorExtension: resolvedExtension)
        return try e1.encodedString(httpsBaseURL: httpsBaseURL)
    }

    // MARK: Parsing

    /// Parses and validates a pairing QR payload (Appendix E.1 or legacy
    /// `gb://?...`/`gb-t-46456://add?...`). Leading/trailing whitespace is
    /// ignored; all other syntax is checked strictly.
    public static func parse(_ payload: String) throws -> GBDeviceQRCode {
        let trimmed = payload.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw GBDeviceQRCodeError.malformedPayload
        }
        let scheme: String?
        if let range = trimmed.range(of: "://") {
            scheme = String(trimmed[..<range.lowerBound])
        } else {
            scheme = nil
        }
        let loweredScheme = scheme?.lowercased()

        if loweredScheme == Self.scheme || loweredScheme == Self.legacyScheme {
            guard let components = URLComponents(string: trimmed) else {
                throw GBDeviceQRCodeError.malformedPayload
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

        if loweredScheme == "https" {
            if let hash = trimmed.firstIndex(of: "#"),
               trimmed[trimmed.index(after: hash)...].contains("gb=") {
                return try parseAppendixE1(trimmed)
            }
            throw GBDeviceQRCodeError.unsupportedScheme(scheme ?? "https")
        }
        if let scheme {
            throw GBDeviceQRCodeError.unsupportedScheme(scheme)
        }
        if trimmed.hasPrefix("gb=") || trimmed.hasPrefix("m=") {
            return try parseAppendixE1(trimmed)
        }
        throw GBDeviceQRCodeError.malformedPayload
    }

    private static func parseAppendixE1(_ payload: String) throws -> GBDeviceQRCode {
        let e1 = try GBAppendixE1QRCode.parse(payload)
        guard let connectionHint = e1.connectionHint, let did = e1.did else {
            throw GBDeviceQRCodeError.missingField("m")
        }
        let profile = e1.payload
        let queryIDString: String?
        if let string = String(data: profile.productInfoQueryID, encoding: .utf8),
           (try? validatePrintableASCII(string, field: "piq", maxLength: 64)) != nil {
            queryIDString = string
        } else {
            queryIDString = nil
        }
        return try GBDeviceQRCode(
            did: did,
            host: connectionHint.host,
            port: connectionHint.port,
            passcode: profile.passcode,
            passcodeSource: .scanProductQR,
            capability: profile.capability,
            productInfoQueryID: queryIDString,
            formatVersion: profile.version,
            vendorID: profile.vendorID,
            brandID: profile.brandID,
            descriptionCode: profile.descriptionCode,
            productInfoQueryIDData: profile.productInfoQueryID,
            manufacturerData: profile.manufacturerData,
            vendorExtension: e1.connectionHint == nil ? e1.vendorExtension : nil
        )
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
            passcodeSource: minimal.passcodeSource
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
                typeURN: typeURN
            )
        }

        return try GBDeviceQRCode(
            did: minimal.did,
            host: minimal.host,
            port: minimal.port,
            passcode: minimal.passcode,
            passcodeSource: minimal.passcodeSource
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
            passcodeSource: source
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
        if let formatVersion {
            guard formatVersion == GBAppendixE1.currentVersion else {
                throw GBDeviceQRCodeError.invalidField(
                    field: "version",
                    reason: "unsupported E.1 payload version \(formatVersion)"
                )
            }
            guard !passcode.isEmpty, GBManualPasscode.isValid(passcode) else {
                throw GBDeviceQRCodeError.invalidField(
                    field: "passcode",
                    reason: "must be a valid 11-digit E.1.7 manual passcode"
                )
            }
            if let capability {
                let required = GBAppendixE1Payload.requiredCapabilityBits
                guard capability & required == required else {
                    throw GBDeviceQRCodeError.invalidField(
                        field: "capability",
                        reason: "E.1 QR products must set capability bits 2 (scan product QR) and 5 (static passcode)"
                    )
                }
            } else {
                throw GBDeviceQRCodeError.missingField("capability")
            }
            guard let vendorID else {
                throw GBDeviceQRCodeError.missingField("vendorID")
            }
            guard vendorID.count == GBAppendixE1.vendorIDLength else {
                throw GBDeviceQRCodeError.invalidField(field: "vendorID", reason: "must be 3 bytes")
            }
            guard vendorID == did.prefix(GBAppendixE1.vendorIDLength) else {
                throw GBDeviceQRCodeError.invalidField(field: "vendorID", reason: "must equal the first 3 DID bytes")
            }
            guard let brandID else {
                throw GBDeviceQRCodeError.missingField("brandID")
            }
            let brandScalars = Array(brandID.unicodeScalars)
            guard brandScalars.count == 1, let scalar = brandScalars.first,
                  (0x20...0x7E).contains(scalar.value) else {
                throw GBDeviceQRCodeError.invalidField(field: "brandID", reason: "must be one printable ASCII byte")
            }
            guard let descriptionCode else {
                throw GBDeviceQRCodeError.missingField("descriptionCode")
            }
            guard descriptionCode.count == GBAppendixE1.descriptionCodeLength else {
                throw GBDeviceQRCodeError.invalidField(field: "descriptionCode", reason: "must be 3 bytes")
            }
            guard let productInfoQueryIDData else {
                throw GBDeviceQRCodeError.missingField("productInfoQueryID")
            }
            guard productInfoQueryIDData.count <= GBAppendixE1.maxProductInfoQueryIDLength else {
                throw GBDeviceQRCodeError.invalidField(field: "productInfoQueryID", reason: "must be at most 32 bytes")
            }
        } else {
            if let vendorID {
                guard vendorID.count == GBAppendixE1.vendorIDLength else {
                    throw GBDeviceQRCodeError.invalidField(field: "vendorID", reason: "must be 3 bytes")
                }
                guard vendorID == did.prefix(GBAppendixE1.vendorIDLength) else {
                    throw GBDeviceQRCodeError.invalidField(field: "vendorID", reason: "must equal the first 3 DID bytes")
                }
            }
            if let brandID {
                let brandScalars = Array(brandID.unicodeScalars)
                guard brandScalars.count == 1, let scalar = brandScalars.first,
                      (0x20...0x7E).contains(scalar.value) else {
                    throw GBDeviceQRCodeError.invalidField(field: "brandID", reason: "must be one printable ASCII byte")
                }
            }
            if let descriptionCode {
                guard descriptionCode.count == GBAppendixE1.descriptionCodeLength else {
                    throw GBDeviceQRCodeError.invalidField(field: "descriptionCode", reason: "must be 3 bytes")
                }
            }
            if let productInfoQueryIDData {
                guard productInfoQueryIDData.count <= GBAppendixE1.maxProductInfoQueryIDLength else {
                    throw GBDeviceQRCodeError.invalidField(field: "productInfoQueryID", reason: "must be at most 32 bytes")
                }
            }
        }
        if let manufacturerData {
            guard (1...255).contains(manufacturerData.count) else {
                throw GBDeviceQRCodeError.invalidField(field: "manu", reason: "must be 1...255 bytes")
            }
        }
        if let vendorExtension {
            guard GBAppendixE1.isUnreservedVendorExtension(vendorExtension) else {
                throw GBDeviceQRCodeError.invalidField(
                    field: "m",
                    reason: "must contain only RFC 3986 unreserved characters"
                )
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

    static func validateHost(_ host: String) throws {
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
