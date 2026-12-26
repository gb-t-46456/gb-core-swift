import Foundation
import GBCodec
import GBCrypto
import GBModel
import GBTransport

/// Device identity and behaviour configuration for `GBDeviceServer`.
public struct GBDeviceConfiguration: Sendable {
    public var name: String
    /// 11-byte device identifier (DID).
    public var did: Data
    /// Two ASCII characters, e.g. "W0".
    public var categoryID: String
    /// Three fixed bytes reported by ProductInfo (产品类型、大类、小类编码).
    public var categoryCode: Data
    public var brandID: String
    public var descriptionCode: String
    public var modelID: Data
    public var productInfoQueryID: String
    public var heartbeatPeriod: UInt32
    public var modelStorageType: GBModelStorageType
    public var feature: UInt8
    /// Capability bitmask advertised on `_ISp._udp`.
    public var capability: UInt16
    /// Capability bitmask advertised on `_ISo._udp`.
    public var associatedCapability: UInt16
    /// Requested UDP port; 0 selects an ephemeral port.
    public var port: UInt16
    public var broadcastVersion: UInt8
    /// Optional ExtendData TXT value for unassociated advertisement.
    public var extendData: String?

    /// 11-byte ASCII digit manual passcode used by 0x00/0x03/0x05.
    public var staticPasscode: Data
    /// Dynamic PIN/QR passcode used by 0x01/0x02/0x04; falls back to staticPasscode.
    public var dynamicPasscode: Data?
    public var pakeSalt: Data
    public var pakeIterations: Int

    public var maxACLRecords: Int
    public var associationWindowInitiallyOpen: Bool
    public var associationWindowDuration: TimeInterval
    /// nil selects 20 for OOB-capable devices and 5 for no-OOB devices.
    public var maxFailedAttempts: Int?

    public var autoReportChanges: Bool
    public var heartbeatEnabled: Bool
    public var supportsTimedValidation: Bool
    public var maxModelSize: Int
    /// BLE/SLE provisioning: advertise support for NetConfigResult (0x51)
    /// status reporting in NetConfigResp.StatusReport (§8.10.4). When false,
    /// the controller disconnects BLE/SLE after NetConfigResp and confirms
    /// provisioning via LAN mDNS discovery.
    public var netconfigStatusReport: Bool

    /// Device attestation credentials. nil makes AttestReq return ERR_CERT_NOT_FOUND.
    public var credentials: GBCredentials?

    /// Originating device type URN (for diagnostics / model encoding).
    public var typeURN: String?

    public init(
        name: String = "GB Simulator Device",
        did: Data? = nil,
        categoryID: String = "00",
        categoryCode: Data? = nil,
        brandID: String = "0",
        descriptionCode: String = "000",
        modelID: Data? = nil,
        productInfoQueryID: String = "1000",
        heartbeatPeriod: UInt32 = 30,
        modelStorageType: GBModelStorageType = .local,
        feature: UInt8 = 0,
        capability: UInt16 = GBDeviceCapability.simulatorDefault,
        associatedCapability: UInt16 = 0x03,
        port: UInt16 = 0,
        broadcastVersion: UInt8 = 0x00,
        extendData: String? = nil,
        staticPasscode: Data? = nil,
        dynamicPasscode: Data? = nil,
        pakeSalt: Data? = nil,
        pakeIterations: Int = 1000,
        maxACLRecords: Int = 16,
        associationWindowInitiallyOpen: Bool = true,
        associationWindowDuration: TimeInterval = 600,
        maxFailedAttempts: Int? = nil,
        autoReportChanges: Bool = true,
        heartbeatEnabled: Bool = true,
        supportsTimedValidation: Bool = true,
        maxModelSize: Int = GBStackConstants.defaultMaxModelSize,
        netconfigStatusReport: Bool = false,
        credentials: GBCredentials? = try? GBCredentials.loadBundled(),
        typeURN: String? = nil
    ) {
        self.name = name
        self.did = did ?? Self.makeRandomDID()
        let category = categoryID.count == 2 ? categoryID : "00"
        self.categoryID = category
        self.categoryCode = categoryCode ?? Self.defaultCategoryCode(categoryID: category)
        self.brandID = brandID
        self.descriptionCode = descriptionCode
        self.modelID = modelID ?? Self.defaultModelID(categoryID: category)
        self.productInfoQueryID = productInfoQueryID
        self.heartbeatPeriod = heartbeatPeriod
        self.modelStorageType = modelStorageType
        self.feature = feature
        self.capability = capability
        self.associatedCapability = associatedCapability
        self.port = port
        self.broadcastVersion = broadcastVersion
        self.extendData = extendData
        self.staticPasscode = staticPasscode ?? Self.makeRandomPasscode()
        self.dynamicPasscode = dynamicPasscode
        self.pakeSalt = pakeSalt ?? Self.makeRandomSalt()
        self.pakeIterations = pakeIterations
        self.maxACLRecords = maxACLRecords
        self.associationWindowInitiallyOpen = associationWindowInitiallyOpen
        self.associationWindowDuration = associationWindowDuration
        self.maxFailedAttempts = maxFailedAttempts
        self.autoReportChanges = autoReportChanges
        self.heartbeatEnabled = heartbeatEnabled
        self.supportsTimedValidation = supportsTimedValidation
        self.maxModelSize = maxModelSize
        self.netconfigStatusReport = netconfigStatusReport
        self.credentials = credentials
        self.typeURN = typeURN
    }

    /// Builds a configuration from a bundled device template.
    public init(
        template: GBDeviceTemplate,
        name: String? = nil,
        did: Data? = nil,
        port: UInt16 = 0,
        staticPasscode: Data? = nil,
        dynamicPasscode: Data? = nil,
        capability: UInt16 = GBDeviceCapability.simulatorDefault,
        modelStorageType: GBModelStorageType = .local,
        heartbeatPeriod: UInt32 = 30,
        credentials: GBCredentials? = try? GBCredentials.loadBundled()
    ) {
        let info = template.typeInfo
        let category = info?.categoryID ?? "00"
        let defaultName = template.description.localized(.enUS)
        let resolvedName = name ?? (defaultName.isEmpty ? template.slug : defaultName)
        self.init(
            name: resolvedName,
            did: did,
            categoryID: category,
            categoryCode: Self.categoryCode(fromTypeCode: info?.codeHex),
            modelID: info?.modelID() ?? Self.defaultModelID(categoryID: category),
            heartbeatPeriod: heartbeatPeriod,
            modelStorageType: modelStorageType,
            capability: capability,
            port: port,
            staticPasscode: staticPasscode,
            dynamicPasscode: dynamicPasscode,
            credentials: credentials,
            typeURN: template.type
        )
    }

    /// Builds a configuration from a bundled product definition.
    public init(
        product: GBProductDefinition,
        name: String? = nil,
        did: Data? = nil,
        port: UInt16 = 0,
        staticPasscode: Data? = nil,
        dynamicPasscode: Data? = nil,
        capability: UInt16 = GBDeviceCapability.simulatorDefault,
        modelStorageType: GBModelStorageType = .local,
        heartbeatPeriod: UInt32 = 30,
        credentials: GBCredentials? = try? GBCredentials.loadBundled()
    ) {
        let info = product.typeInfo
        let category = info?.categoryID ?? "00"
        let defaultName = product.description.localized(.enUS)
        let resolvedName = name ?? (defaultName.isEmpty ? product.slug : defaultName)
        self.init(
            name: resolvedName,
            did: did,
            categoryID: category,
            categoryCode: Self.categoryCode(fromTypeCode: info?.codeHex),
            modelID: info?.modelID() ?? Self.defaultModelID(categoryID: category),
            heartbeatPeriod: heartbeatPeriod,
            modelStorageType: modelStorageType,
            capability: capability,
            port: port,
            staticPasscode: staticPasscode,
            dynamicPasscode: dynamicPasscode,
            credentials: credentials,
            typeURN: product.type
        )
    }

    // MARK: Derived values

    /// No-OOB product: capability bits 0..5 are all zero.
    public var isNoOOBDevice: Bool {
        capability & 0x003F == 0
    }

    public var effectiveMaxFailedAttempts: Int {
        maxFailedAttempts ?? (isNoOOBDevice ? 5 : 20)
    }

    /// Passcode sources accepted by this device, derived from capability bits.
    public var supportedPasscodeSources: [UInt8] {
        if isNoOOBDevice { return [GBPasscodeSource.noOOB.rawValue] }
        var result: [UInt8] = []
        if capability & GBDeviceCapability.staticPasscode != 0 {
            result.append(GBPasscodeSource.staticPasscode.rawValue)
        }
        if capability & GBDeviceCapability.productPIN != 0 {
            result.append(GBPasscodeSource.productDynamicPIN.rawValue)
        }
        if capability & GBDeviceCapability.configPIN != 0 {
            result.append(GBPasscodeSource.configDynamicPIN.rawValue)
        }
        if capability & GBDeviceCapability.configScansProductQR != 0 {
            result.append(GBPasscodeSource.scanProductQR.rawValue)
        }
        if capability & GBDeviceCapability.productScansConfigQR != 0 {
            result.append(GBPasscodeSource.scanConfigQR.rawValue)
        }
        if capability & GBDeviceCapability.nfc != 0 {
            result.append(GBPasscodeSource.nfc.rawValue)
        }
        return result
    }

    /// Salt normalized to 16...32 bytes.
    public var normalizedPakeSalt: Data {
        if pakeSalt.count >= 16 && pakeSalt.count <= 32 { return pakeSalt }
        if pakeSalt.count > 32 { return Data(pakeSalt.prefix(32)) }
        return pakeSalt + Data(repeating: 0, count: 16 - pakeSalt.count)
    }

    /// Iterations clamped to the protocol range 1000...100000.
    public var normalizedPakeIterations: Int {
        min(100_000, max(1_000, pakeIterations))
    }

    /// CategoryCode reported by ProductInfo: always exactly 3 bytes.
    public var normalizedCategoryCode: Data {
        var data = Data(categoryCode.prefix(3))
        if data.count < 3 {
            data.append(Data(repeating: 0, count: 3 - data.count))
        }
        return data
    }

    // MARK: Factory helpers

    public static func makeRandomDID() -> Data {
        GBCrypto.randomBytes(11)
    }

    /// Generates an 11-digit static manual passcode conforming to Appendix
    /// E.1.7 (random first 10 digits plus weighted mod-10 check digit).
    public static func makeRandomPasscode() -> Data {
        while true {
            let random = GBCrypto.randomBytes(GBManualPasscode.payloadDigitCount)
            var scalars: [Unicode.Scalar] = []
            scalars.reserveCapacity(GBManualPasscode.length)
            for byte in random {
                scalars.append(Unicode.Scalar(0x30 + (byte % 10)) ?? "0")
            }
            let first10 = String(String.UnicodeScalarView(scalars))
            guard let check = GBManualPasscode.checkDigit(forFirst10: first10) else { continue }
            scalars.append(Unicode.Scalar(0x30 + check) ?? "0")
            return Data(String(String.UnicodeScalarView(scalars)).utf8)
        }
    }

    public static func makeRandomSalt() -> Data {
        GBCrypto.randomBytes(16)
    }

    public static func defaultCategoryCode(categoryID: String) -> Data {
        var data = Data(categoryID.utf8.prefix(2))
        if data.count < 2 { data.append(0x30) }
        return Data([0x00]) + data
    }

    public static func categoryCode(fromTypeCode codeHex: String?) -> Data {
        guard let codeHex, codeHex.count >= 6 else { return Data([0x00, 0x30, 0x30]) }
        let suffix = String(codeHex.suffix(6))
        guard let parsed = Data(hex: suffix), parsed.count == 3 else {
            return Data([0x00, 0x30, 0x30])
        }
        return parsed
    }

    public static func defaultModelID(categoryID: String) -> Data {
        var data = Data([0x00, 0x47, 0x42, 0x53]) // standard version 0 + "GBS"
        data.append(UInt8(truncatingIfNeeded: categoryID.utf8.first ?? 0x30))
        data.append(contentsOf: [0x01, 0x00, 0x01, 0x00])
        return data
    }
}
