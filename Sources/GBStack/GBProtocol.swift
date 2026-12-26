import Foundation

/// Business / application opcodes used by the LAN (Part 1) device stack.
public enum GBOpCode {
    // Product info & local model query
    public static let productInfoRequest: UInt8 = 0x0D
    public static let productInfoResponse: UInt8 = 0x0E
    public static let localModelRequest: UInt8 = 0x0F
    public static let localModelResponse: UInt8 = 0x10

    // Configuration association (plaintext security-session layer)
    public static let pbkdfParamReq: UInt8 = 0x11
    public static let pbkdfParamResp: UInt8 = 0x12
    public static let pake1: UInt8 = 0x13
    public static let pake2: UInt8 = 0x14
    public static let pake3: UInt8 = 0x15
    public static let pakeResult: UInt8 = 0x16
    public static let attestReq: UInt8 = 0x17
    public static let attestResp: UInt8 = 0x18
    public static let provisionConfig: UInt8 = 0x19
    public static let provisionResult: UInt8 = 0x1A

    // ACL management (inside an encrypted session)
    public static let assocQueryRequest: UInt8 = 0x21
    public static let assocQueryResponse: UInt8 = 0x22
    public static let assocDeleteRequest: UInt8 = 0x23
    public static let assocDeleteResponse: UInt8 = 0x24
    public static let assocDeleteNotify: UInt8 = 0x25

    // Session establishment / maintenance (plaintext except close)
    public static let sessionReq: UInt8 = 0x46
    public static let sessionRsp: UInt8 = 0x47
    public static let sessionFinish: UInt8 = 0x48
    public static let sessionClose: UInt8 = 0x49
    public static let heartbeat: UInt8 = 0x4A

    // Network configuration provisioning over BLE/SLE (inside an encrypted session)
    public static let netConfigRequest: UInt8 = 0x4F
    public static let netConfigResponse: UInt8 = 0x50
    public static let netConfigResult: UInt8 = 0x51

    // Business interaction (inside an encrypted session)
    public static let propertyReadRequest: UInt8 = 0x58
    public static let propertyReadResponse: UInt8 = 0x59
    public static let propertyWriteRequest: UInt8 = 0x5A
    public static let propertyWriteResponse: UInt8 = 0x5B
    public static let timedPropertyWriteRequest: UInt8 = 0x5C
    public static let actionInvokeRequest: UInt8 = 0x5D
    public static let actionInvokeResponse: UInt8 = 0x5E
    public static let timedActionInvokeRequest: UInt8 = 0x5F
    public static let propertyReport: UInt8 = 0x60
    public static let eventReport: UInt8 = 0x61

    /// Error response for an unsupported opcode: `0xFF | originalOpcode`.
    public static let unsupported: UInt8 = 0xFF
}

/// Command feedback codes (business response entries, 16-bit).
public enum GBFeedbackCode: UInt16, Sendable, Equatable {
    case success = 0
    case unauthorized = 1
    case formatError = 2
    case propertyNotFound = 3
    case actionNotFound = 4
    case propertyNotWritable = 5
    case propertyNotReadable = 6
    case timeout = 7
    case remoteControlInactive = 8
    case unsupported = 9
    case valueOutOfRange = 10
    case programSelectionError = 11
    case currentModeUnsupported = 12
    case runningCannotExecute = 13
}

/// Property/action interface return codes.
public enum GBBusinessRetCode: UInt8, Sendable, Equatable {
    case success = 0
    case failure = 1
    case partialSuccess = 11
    case validTimeExpired = 12
    case timedValidationUnsupported = 13
    case timeNotSynchronized = 14
}

/// Product info query return codes (table 8-2-3).
public enum GBProductInfoRetCode: UInt8, Sendable, Equatable {
    case success = 0
    case missingParam = 11
    case vendorNotFound = 12
    case productNotFound = 13
    case resourceNotFound = 14
    case unauthorized = 15
    case serviceUnavailable = 16
    case internalError = 17
    case timeout = 18
    case notSupported = 19
}

/// Local model query return codes (table 8-4-4).
public enum GBModelQueryRetCode: UInt8, Sendable, Equatable {
    case success = 0
    case missingParam = 11
    case vendorNotFound = 12
    case productNotFound = 13
    case resourceNotFound = 14
    case unauthorized = 15
    case serviceUnavailable = 16
    case internalError = 17
    case profileNotFound = 18
    case profileStorageMismatch = 19
    case bridgeSubnetFail = 20
    case timeout = 21
    case notSupported = 22
    case profileOffsetError = 23
}

/// Configuration association ErrorCode values (table 8-5-17).
public enum GBAssociationError: UInt8, Sendable, Equatable {
    case success = 0x00
    case paramInvalid = 0x02
    case certInvalid = 0x0B
    case pakeConfirmFailed = 0x0C
    case decryptFailed = 0x0D
    case aclFull = 0x0E
    case certNotFound = 0x0F
    case timeout = 0x10
    case assocBusy = 0x12
    case windowClosed = 0x13
    case attemptsExceeded = 0x14
    case unknown = 0xFF
}

/// Session establishment error codes (M2 SessionRsp).
public enum GBSessionErrorCode: UInt8, Sendable, Equatable {
    case ltkNotFound = 11
    case authFailed = 12
    case decryptFailed = 13
    case expired = 14
    case userClose = 15
    case busy = 16
}

/// PasscodeSource values (table 8-5-4).
public enum GBPasscodeSource: UInt8, CaseIterable, Sendable {
    case staticPasscode = 0x00
    case productDynamicPIN = 0x01
    case configDynamicPIN = 0x02
    case scanProductQR = 0x03
    case scanConfigQR = 0x04
    case nfc = 0x05
    case noOOB = 0xFF

    public var isDynamic: Bool {
        switch self {
        case .productDynamicPIN, .configDynamicPIN, .scanConfigQR: return true
        default: return false
        }
    }
}

/// NetConfig RetCode / StatusCode values (§8.10.1).
public enum GBNetConfigRetCode: UInt8, CaseIterable, Sendable, Equatable {
    case success = 0
    case bandUnsupported = 11
    case scanNameNotFound = 12
    case scanUnknown = 13
    case assocUnreachable = 14
    case assocAuthFail = 15
    case assocUnknown = 16
    case dhcpTimeout = 17
    case dhcpUnknown = 18
}

/// Model storage form (table 8-2-7).
public enum GBModelStorageType: UInt8, CaseIterable, Sendable {
    case local = 0
    case cloud = 1
    case general = 2
    case both = 3
}

/// Heartbeat / ACL constants.
public enum GBStackConstants {
    public static let maxSessionLifetime: TimeInterval = 7 * 24 * 60 * 60
    public static let sessionNegotiationTimeout: TimeInterval = 5
    public static let pakePhaseTimeout: TimeInterval = 30
    /// Controller waits for NetConfigResp / NetConfigResult (§8.10.4).
    public static let netConfigResponseTimeout: TimeInterval = 5
    public static let netConfigResultTimeout: TimeInterval = 300
    /// BLE/SLE transport framing overhead over ATT: the application MSS is
    /// `ATT_MTU - 7` (Part 1 §7.1.5 table 7-1-13) and the minimum ATT MTU is 23.
    public static let bleMinimumAttMTU: UInt16 = 23
    public static let bleFramingOverhead = 7
    public static func bleEffectiveAttMTU(_ attMTU: UInt16) -> UInt16 {
        max(attMTU, bleMinimumAttMTU)
    }
    public static func bleMSS(forAttMTU attMTU: UInt16) -> Int {
        Int(bleEffectiveAttMTU(attMTU)) - bleFramingOverhead
    }
    public static let defaultMaxModelSize = 512 * 1024
    public static let specialCtrID = Data([0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    public static let aclPermissionRead: UInt8 = 1
    public static let aclPermissionControl: UInt8 = 2
    public static let aclPermissionAll: UInt8 = 3
}
