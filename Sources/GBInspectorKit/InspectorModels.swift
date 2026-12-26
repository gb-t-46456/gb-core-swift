import Foundation
import GBDeviceCoreKit

// MARK: - Protocol names

public enum GBProtocolNames {
    public static func opcode(_ code: UInt8) -> String {
        switch code {
        case GBOpCode.productInfoRequest: return "0x0D ProductInfoRequest"
        case GBOpCode.productInfoResponse: return "0x0E ProductInfoResponse"
        case GBOpCode.localModelRequest: return "0x0F LocalModelRequest"
        case GBOpCode.localModelResponse: return "0x10 LocalModelResponse"
        case GBOpCode.pbkdfParamReq: return "0x11 PBKDFParamReq"
        case GBOpCode.pbkdfParamResp: return "0x12 PBKDFParamResp"
        case GBOpCode.pake1: return "0x13 Pake1"
        case GBOpCode.pake2: return "0x14 Pake2"
        case GBOpCode.pake3: return "0x15 Pake3"
        case GBOpCode.pakeResult: return "0x16 PakeResult"
        case GBOpCode.attestReq: return "0x17 AttestReq"
        case GBOpCode.attestResp: return "0x18 AttestResp"
        case GBOpCode.provisionConfig: return "0x19 ProvisionConfig"
        case GBOpCode.provisionResult: return "0x1A ProvisionResult"
        case GBOpCode.assocQueryRequest: return "0x21 AssocQueryRequest"
        case GBOpCode.assocQueryResponse: return "0x22 AssocQueryResponse"
        case GBOpCode.assocDeleteRequest: return "0x23 AssocDeleteRequest"
        case GBOpCode.assocDeleteResponse: return "0x24 AssocDeleteResponse"
        case GBOpCode.assocDeleteNotify: return "0x25 AssocDeleteNotify"
        case GBOpCode.sessionReq: return "0x46 SessionReq"
        case GBOpCode.sessionRsp: return "0x47 SessionRsp"
        case GBOpCode.sessionFinish: return "0x48 SessionFinish"
        case GBOpCode.sessionClose: return "0x49 SessionClose"
        case GBOpCode.heartbeat: return "0x4A Heartbeat"
        case GBOpCode.netConfigRequest: return "0x4F NetConfigReq"
        case GBOpCode.netConfigResponse: return "0x50 NetConfigResp"
        case GBOpCode.netConfigResult: return "0x51 NetConfigResult"
        case GBOpCode.propertyReadRequest: return "0x58 PropertyReadRequest"
        case GBOpCode.propertyReadResponse: return "0x59 PropertyReadResponse"
        case GBOpCode.propertyWriteRequest: return "0x5A PropertyWriteRequest"
        case GBOpCode.propertyWriteResponse: return "0x5B PropertyWriteResponse"
        case GBOpCode.timedPropertyWriteRequest: return "0x5C TimedPropertyWriteRequest"
        case GBOpCode.actionInvokeRequest: return "0x5D ActionInvokeRequest"
        case GBOpCode.actionInvokeResponse: return "0x5E ActionInvokeResponse"
        case GBOpCode.timedActionInvokeRequest: return "0x5F TimedActionInvokeRequest"
        case GBOpCode.propertyReport: return "0x60 PropertyReport"
        case GBOpCode.eventReport: return "0x61 EventReport"
        case GBOpCode.unsupported: return "0xFF Unsupported"
        default: return String(format: "0x%02X Unknown", code)
        }
    }

    public static func shortOpcode(_ code: UInt8) -> String {
        String(format: "0x%02X", code)
    }

    public static func feedback(_ code: UInt16) -> String {
        switch code {
        case 0: return "SUCCESS"
        case 1: return "UNAUTHORIZED"
        case 2: return "FORMAT_ERROR"
        case 3: return "PROPERTY_NOT_FOUND"
        case 4: return "ACTION_NOT_FOUND"
        case 5: return "PROPERTY_NOT_WRITABLE"
        case 6: return "PROPERTY_NOT_READABLE"
        case 7: return "TIMEOUT"
        case 8: return "REMOTE_CONTROL_INACTIVE"
        case 9: return "UNSUPPORTED"
        case 10: return "VALUE_OUT_OF_RANGE"
        case 11: return "PROGRAM_SELECTION_ERROR"
        case 12: return "CURRENT_MODE_UNSUPPORTED"
        case 13: return "RUNNING_CANNOT_EXECUTE"
        default: return "UNKNOWN(\(code))"
        }
    }

    public static func businessRetCode(_ code: UInt8) -> String {
        switch code {
        case 0: return "SUCCESS"
        case 1: return "FAILURE"
        case 11: return "PARTIAL_SUCCESS"
        case 12: return "VALID_TIME_EXPIRED"
        case 13: return "TIMED_VALIDATION_UNSUPPORTED"
        case 14: return "TIME_NOT_SYNCHRONIZED"
        default: return "UNKNOWN(\(code))"
        }
    }

    public static func productInfoRetCode(_ code: UInt8) -> String {
        switch code {
        case 0: return "SUCCESS"
        case 11: return "MISSING_PARAM"
        case 12: return "VENDOR_NOT_FOUND"
        case 13: return "PRODUCT_NOT_FOUND"
        case 14: return "RESOURCE_NOT_FOUND"
        case 15: return "UNAUTHORIZED"
        case 16: return "SERVICE_UNAVAILABLE"
        case 17: return "INTERNAL_ERROR"
        case 18: return "TIMEOUT"
        case 19: return "NOT_SUPPORTED"
        default: return "UNKNOWN(\(code))"
        }
    }

    public static func modelQueryRetCode(_ code: UInt8) -> String {
        switch code {
        case 0: return "SUCCESS"
        case 11: return "MISSING_PARAM"
        case 12: return "VENDOR_NOT_FOUND"
        case 13: return "PRODUCT_NOT_FOUND"
        case 14: return "RESOURCE_NOT_FOUND"
        case 15: return "UNAUTHORIZED"
        case 16: return "SERVICE_UNAVAILABLE"
        case 17: return "INTERNAL_ERROR"
        case 18: return "PROFILE_NOT_FOUND"
        case 19: return "PROFILE_STORAGE_MISMATCH"
        case 20: return "BRIDGE_SUBNET_FAIL"
        case 21: return "TIMEOUT"
        case 22: return "NOT_SUPPORTED"
        case 23: return "PROFILE_OFFSET_ERROR"
        default: return "UNKNOWN(\(code))"
        }
    }

    public static func associationError(_ code: UInt8) -> String {
        switch code {
        case 0x00: return "SUCCESS"
        case 0x02: return "PARAM_INVALID"
        case 0x0B: return "CERT_INVALID"
        case 0x0C: return "PAKE_CONFIRM_FAILED"
        case 0x0D: return "DECRYPT_FAILED"
        case 0x0E: return "ACL_FULL"
        case 0x0F: return "CERT_NOT_FOUND"
        case 0x10: return "TIMEOUT"
        case 0x12: return "ASSOC_BUSY"
        case 0x13: return "WINDOW_CLOSED"
        case 0x14: return "ATTEMPTS_EXCEEDED"
        case 0xFF: return "UNKNOWN"
        default: return String(format: "ERR_0x%02X", code)
        }
    }

    public static func sessionError(_ code: UInt8) -> String {
        switch code {
        case 0: return "SUCCESS"
        case 11: return "LTK_NOT_FOUND"
        case 12: return "AUTH_FAILED"
        case 13: return "DECRYPT_FAILED"
        case 14: return "EXPIRED"
        case 15: return "USER_CLOSE"
        case 16: return "BUSY"
        default: return "UNKNOWN(\(code))"
        }
    }

    public static func netConfigRetCode(_ code: UInt8) -> String {
        switch code {
        case 0: return "SUCCESS"
        case 11: return "BAND_UNSUPPORTED"
        case 12: return "SCAN_NAME_NOT_FOUND"
        case 13: return "SCAN_UNKNOWN"
        case 14: return "ASSOC_UNREACHABLE"
        case 15: return "ASSOC_AUTH_FAIL"
        case 16: return "ASSOC_UNKNOWN"
        case 17: return "DHCP_TIMEOUT"
        case 18: return "DHCP_UNKNOWN"
        default: return "UNKNOWN(\(code))"
        }
    }

    public static func passcodeSource(_ source: GBPasscodeSource) -> String {
        switch source {
        case .staticPasscode: return "Static Passcode (0x00)"
        case .productDynamicPIN: return "Product Dynamic PIN (0x01)"
        case .configDynamicPIN: return "Config Dynamic PIN (0x02)"
        case .scanProductQR: return "Scan Product QR (0x03)"
        case .scanConfigQR: return "Scan Config QR (0x04)"
        case .nfc: return "NFC (0x05)"
        case .noOOB: return "No-OOB (0xFF)"
        }
    }

    public static func storageType(_ type: UInt8) -> String {
        switch type {
        case 0: return "Local (0)"
        case 1: return "Cloud (1)"
        case 2: return "General (2)"
        case 3: return "Local+Cloud (3)"
        default: return "Unknown (\(type))"
        }
    }

    public static func permission(_ value: UInt8) -> String {
        if value == GBStackConstants.aclPermissionAll { return "ALL (3)" }
        var parts: [String] = []
        if value & GBStackConstants.aclPermissionRead != 0 { parts.append("READ") }
        if value & GBStackConstants.aclPermissionControl != 0 { parts.append("CONTROL") }
        if parts.isEmpty { return "NONE (\(value))" }
        return "\(parts.joined(separator: "|")) (\(value))"
    }

    public static func transportFrameDescription(_ frame: GBTransportFrame) -> String {
        let flag = frame.flag
        var parts: [String] = []
        parts.append("ver=\(flag.version)")
        parts.append(flag.isReliable ? "reliable" : "unreliable")
        if flag.isReliable {
            let typeName: String
            switch GBReliableFrameType(rawValue: flag.type) {
            case .endOrSingle: typeName = "END_OR_SINGLE"
            case .start: typeName = "START"
            case .middle: typeName = "MIDDLE"
            case .ack: typeName = "ACK"
            case nil: typeName = "UNKNOWN(\(flag.type))"
            }
            parts.append("type=\(typeName)")
        } else {
            let typeName: String
            switch GBUnreliableFrameType(rawValue: flag.type) {
            case .data: typeName = "DATA"
            case .syncRequest: typeName = "SYNC_REQUEST"
            case .syncResponse: typeName = "SYNC_RESPONSE"
            case .syncConfirm: typeName = "SYNC_CONFIRM"
            case nil: typeName = "UNKNOWN(\(flag.type))"
            }
            parts.append("type=\(typeName)")
        }
        if flag.isExtended { parts.append("extended") }
        if let seq = frame.seq { parts.append("seq=\(seq)") }
        if let params = frame.params {
            parts.append("txWindow=\(params.txWindow)")
            parts.append("maxRxBuf=\(params.maxRxBuf)")
            parts.append("syncNonce=\(params.syncNonce.hexString)")
        }
        parts.append("payload=\(frame.payload.count) B")
        return parts.joined(separator: " ")
    }

    public static func sessionFrameDescription(_ frame: GBSessionFrame) -> String {
        var parts: [String] = []
        var flags: [String] = []
        if frame.flag.contains(.encrypted) { flags.append("ENC") }
        if frame.flag.contains(.hasSrcDID) { flags.append("SRC") }
        if frame.flag.contains(.hasDstDID) { flags.append("DST") }
        if frame.flag.contains(.group) { flags.append("GROUP") }
        parts.append("flag=0x\(String(format: "%02X", frame.flag.rawValue))[\(flags.joined(separator: "|"))]")
        if let sid = frame.sessionID { parts.append("sessionID=\(sid)(0x\(String(format: "%04X", sid)))") }
        if let msgID = frame.msgID { parts.append("msgID=\(msgID)") }
        if let src = frame.srcDID { parts.append("src=\(src.hexString)") }
        if let dst = frame.dstDID { parts.append("dst=\(dst.hexString)") }
        if let first = frame.payload.first {
            parts.append("payload=\(frame.payload.count) B [\(opcode(first))]")
        } else {
            parts.append("payload=0 B")
        }
        return parts.joined(separator: " ")
    }
}

// MARK: - Connection / status models

public enum InspectorConnectionState: Equatable, Sendable {
    case idle
    case connecting
    case synced
    case associated
    case sessionActive

    public var label: String {
        switch self {
        case .idle: return "Idle"
        case .connecting: return "Connecting"
        case .synced: return "Synced"
        case .associated: return "Associated"
        case .sessionActive: return "Session Active"
        }
    }
}

public struct GBProductInfo: Equatable, Sendable {
    public var modelID: Data
    public var categoryCode: Data
    public var heartbeatPeriod: UInt32
    public var modelStorageType: UInt8
    public var feature: UInt8
    public var productInfoQueryID: String

    public var modelIDHex: String { modelID.hexString }
}

public struct GBAttestationResult: Equatable, Sendable {
    public var nonce: Data
    public var signature: Data
    public var certChain: Data
    public var requestedChain: Bool
}

public struct GBAssociationResult: Equatable, Sendable {
    public var ltk: Data
    public var ltkID: Data
    public var unitID: Data
    public var unitName: String
    public var utc: UInt32
    public var salt: Data
    public var iterations: Int
    public var passcodeSource: GBPasscodeSource
    public var pakeTranscript: Data
    public var attestation: GBAttestationResult
}

public struct GBSessionInfo: Equatable, Sendable {
    public var controllerSessionID: UInt16
    public var deviceSessionID: UInt16
    public var ltkID: Data
    public var txMsgID: UInt32
    public var rxMsgID: UInt32
    public var utc: UInt32
    public var establishedAt: Date
    /// MIC length of encrypted session frames: 8 on IP bearers, 4 on BLE/SLE.
    public var micLength: Int = GBSessionCodec.ipMICLength
}

// MARK: - Business models

/// One decoded business TLV entry. Failure entries carry a 16-bit feedback
/// code instead of a value.
public struct GBBusinessEntry: Equatable, Sendable, Identifiable {
    public enum Kind: Equatable, Sendable {
        case value(Data)
        case failure(UInt16)
    }

    public var tag: UInt16
    public var kind: Kind

    public var id: String { "\(tag)-\(String(describing: kind))" }
    public var cid: UInt8 { UInt8(truncatingIfNeeded: tag >> 8) }
    public var pid: UInt8 { UInt8(truncatingIfNeeded: tag) }
    public var isFailure: Bool {
        if case .failure = kind { return true }
        return false
    }
    public var feedback: UInt16? {
        if case .failure(let code) = kind { return code }
        return nil
    }
    public var value: Data? {
        if case .value(let data) = kind { return data }
        return nil
    }
}

public struct GBPropertyReadResult: Equatable, Sendable {
    public var txid: UInt8
    public var retCode: UInt8
    public var entries: [GBBusinessEntry]
}

public struct GBPropertyWriteItem: Equatable, Sendable {
    public var tag: UInt16
    public var value: Data

    public init(tag: UInt16, value: Data) {
        self.tag = tag
        self.value = value
    }
}

public struct GBPropertyWriteResult: Equatable, Sendable {
    public var txid: UInt8
    public var retCode: UInt8
    public var failures: [GBBusinessEntry]
}

public struct GBActionInvokeResult: Equatable, Sendable {
    public var txid: UInt8
    public var retCode: UInt8
    public var cid: UInt8?
    public var aid: UInt8?
    public var feedback: UInt16?
    public var outputs: [UInt8: Data]
}

public struct GBACLRecordInfo: Equatable, Sendable, Identifiable {
    public var cfgLTKID: Data
    public var ltkID: Data
    public var permission: UInt8
    public var ctrID: Data
    public var unitID: Data
    public var unitName: String

    public var id: String { ltkID.hexString }
}

public struct GBACLDeleteResult: Equatable, Sendable {
    public var ltkID: Data
    public var success: Bool
}

public struct GBPropertyReport: Equatable, Sendable {
    public var entries: [GBBusinessEntry]
    public var receivedAt: Date
}

public struct GBEventReport: Equatable, Sendable {
    public var tag: UInt16
    public var arguments: [GBBusinessEntry]
    public var receivedAt: Date
}

public struct GBACLDeleteNotification: Equatable, Sendable {
    public var unitID: Data
    public var unitName: String
    public var receivedAt: Date
}

// MARK: - NetConfig

public struct GBNetConfigProvisioningResult: Equatable, Sendable {
    public var response: GBNetConfigResponse
    public var result: GBNetConfigResult?

    public init(response: GBNetConfigResponse, result: GBNetConfigResult? = nil) {
        self.response = response
        self.result = result
    }
}

// MARK: - Local model query

public struct GBModelQueryResult: Equatable, Sendable {
    public var jobID: UInt32
    public var storageType: UInt8
    public var sha256: Data
    public var data: Data
    public var model: GBRemoteModel?
    public var parseError: String?
    public var elapsed: TimeInterval
}

/// Wire value conversion helpers shared by the UI and tests.
public enum GBBusinessValue {
    /// Parses the mixed success/failure business TLV layout used in property
    /// read responses. A zero length byte marks a two-byte `feedback` field
    /// instead of a value.
    public static func parseEntries(_ data: Data) throws -> [GBBusinessEntry] {
        var reader = ByteReader(data)
        var entries: [GBBusinessEntry] = []
        while !reader.isAtEnd {
            let tag = try reader.readUInt16BE()
            let length = try GBVarLength.decode(&reader)
            if length == 0 {
                let feedback = try reader.readUInt16LE()
                entries.append(GBBusinessEntry(tag: tag, kind: .failure(feedback)))
            } else {
                let value = try reader.readBytes(length)
                entries.append(GBBusinessEntry(tag: tag, kind: .value(value)))
            }
        }
        return entries
    }

    /// Parses only failure TLV entries (tag + 0x00 + feedback LE).
    public static func parseFailures(_ data: Data) throws -> [GBBusinessEntry] {
        try parseEntries(data)
    }

    /// Encodes a value for a property/argument using the remote model
    /// declaration. `scaleDecimals` is the count of fractional decimal digits
    /// (for example `2` for two decimal places).
    public static func encode(_ value: GBValue, format: GBFormat, scaleDecimals: Int = 0) throws -> Data {
        try GBValueCodec.encode(value, format: format, scaleByte: scaleDecimals)
    }

    public static func decode(_ data: Data, format: GBFormat) throws -> GBValue {
        try GBValueCodec.decode(data, format: format)
    }
}

// MARK: - Errors

public enum InspectorError: Error, LocalizedError, Equatable, CustomStringConvertible {
    case notConnected
    case syncFailed(String)
    case timeout(String)
    case deviceDIDMissing
    case sessionNotEstablished
    case unsupportedOpcode(UInt8)
    case association(code: UInt8)
    case session(code: UInt8)
    case productInfo(code: UInt8)
    case modelQuery(code: UInt8)
    case invalidResponse(String)
    case crypto(String)
    case encoding(String)
    case modelTransfer(String)
    case netConfig(code: UInt8)
    case cancelled

    public var errorDescription: String? { description }

    public var description: String {
        switch self {
        case .notConnected: return "Not connected to a device"
        case .syncFailed(let reason): return "Transport sync failed: \(reason)"
        case .timeout(let what): return "Timed out waiting for \(what)"
        case .deviceDIDMissing: return "Device DID is unknown; query product info or enter it manually"
        case .sessionNotEstablished: return "No active encrypted session"
        case .unsupportedOpcode(let opcode):
            return "Device reported unsupported opcode \(GBProtocolNames.opcode(opcode))"
        case .association(let code):
            return "Association failed: \(GBProtocolNames.associationError(code)) (\(String(format: "0x%02X", code)))"
        case .session(let code):
            return "Session establishment failed: \(GBProtocolNames.sessionError(code)) (\(code))"
        case .productInfo(let code):
            return "Product info failed: \(GBProtocolNames.productInfoRetCode(code)) (\(code))"
        case .modelQuery(let code):
            return "Model query failed: \(GBProtocolNames.modelQueryRetCode(code)) (\(code))"
        case .invalidResponse(let reason): return "Invalid response: \(reason)"
        case .crypto(let reason): return "Crypto error: \(reason)"
        case .encoding(let reason): return "Encoding error: \(reason)"
        case .modelTransfer(let reason): return "Model transfer error: \(reason)"
        case .netConfig(let code):
            return "NetConfig failed: \(GBProtocolNames.netConfigRetCode(code)) (\(code))"
        case .cancelled: return "Operation cancelled"
        }
    }
}
