import Foundation
import GBCodec

/// Application transport layer constants and frame codec (Part 1 §7.1.2).
///
/// Frame layout:
/// `Flag(1) | [SEQ(1) if reliable] | Length(u16 LE) | [OTL(u16 LE) | Option] | Payload`
/// where `Length` counts every byte after the length field itself.
public enum GBTransportConstants {
    public static let defaultMSS = 1400
    public static let defaultWindow: UInt8 = 4
    public static let defaultMaxRxBuf: UInt16 = 8192
    public static let maxWindow = 127
    public static let defaultRetransmitTimeout: TimeInterval = 0.5
    public static let maxRetransmitTimeout: TimeInterval = 8.0
    public static let maxRetransmits = 5
    public static let defaultSyncTimeout: TimeInterval = 0.5
    public static let maxSyncRetransmits = 5
    public static let delayedAckInterval: TimeInterval = 0.010
    public static let reassemblyTimeout: TimeInterval = 40.0
    public static let maxMessageSize = 65535
    public static let transParamsOptionType: UInt8 = 0x01
    public static let transParamsLength = 7
}

/// Transport layer return codes (table 7-1-6); local notifications only.
public enum GBTransportResultCode: UInt8, Sendable, Equatable {
    case success = 0x00
    case retryExceeded = 0x01
    case exceedMaxSize = 0x02
    case syncDone = 0x03
}

/// Flag byte (table 7-1-2 / 7-1-3).
public struct GBTransportFlag: Equatable, Sendable {
    public var version: UInt8
    public var isExtended: Bool
    public var isReliable: Bool
    public var type: UInt8
    public var reserve: UInt8

    public init(isExtended: Bool = false, isReliable: Bool = false, type: UInt8 = 0, version: UInt8 = 0, reserve: UInt8 = 0) {
        self.version = version
        self.isExtended = isExtended
        self.isReliable = isReliable
        self.type = type
        self.reserve = reserve
    }

    public init(raw: UInt8) {
        version = raw & 0x07
        isExtended = raw & 0x08 != 0
        isReliable = raw & 0x10 != 0
        type = (raw >> 5) & 0x03
        reserve = (raw >> 7) & 0x01
    }

    public var rawValue: UInt8 {
        (version & 0x07)
            | (isExtended ? 0x08 : 0)
            | (isReliable ? 0x10 : 0)
            | ((type & 0x03) << 5)
            | ((reserve & 0x01) << 7)
    }
}

/// Reliable frame types (table 7-1-3, reliable bit = 1).
public enum GBReliableFrameType: UInt8, Sendable {
    case endOrSingle = 0
    case start = 1
    case middle = 2
    case ack = 3
}

/// Unreliable frame types (table 7-1-3, reliable bit = 0).
public enum GBUnreliableFrameType: UInt8, Sendable {
    case data = 0
    case syncRequest = 1
    case syncResponse = 2
    case syncConfirm = 3
}

/// TRANS_PARAMS option payload (table 7-1-5).
public struct GBTransportParams: Equatable, Sendable {
    public var txWindow: UInt8
    public var maxRxBuf: UInt16
    public var syncNonce: Data

    public init(txWindow: UInt8, maxRxBuf: UInt16, syncNonce: Data) {
        self.txWindow = txWindow
        self.maxRxBuf = maxRxBuf
        self.syncNonce = syncNonce
    }

    public func encoded() -> Data {
        var out = Data()
        out.append(txWindow)
        out.append(UInt8(truncatingIfNeeded: maxRxBuf))
        out.append(UInt8(truncatingIfNeeded: maxRxBuf >> 8))
        out.append(syncNonce.prefix(4))
        if syncNonce.count < 4 { out.append(Data(repeating: 0, count: 4 - syncNonce.count)) }
        return out
    }

    public static func decode(_ data: Data) -> GBTransportParams? {
        guard data.count >= 7 else { return nil }
        let bytes = [UInt8](data)
        let maxRx = UInt16(bytes[1]) | (UInt16(bytes[2]) << 8)
        return GBTransportParams(
            txWindow: bytes[0],
            maxRxBuf: maxRx,
            syncNonce: Data(bytes[3..<7])
        )
    }
}

/// Parsed transport frame.
public struct GBTransportFrame: Equatable, Sendable {
    public var flag: GBTransportFlag
    public var seq: UInt8?
    public var params: GBTransportParams?
    public var payload: Data

    public init(flag: GBTransportFlag, seq: UInt8? = nil, params: GBTransportParams? = nil, payload: Data = Data()) {
        self.flag = flag
        self.seq = seq
        self.params = params
        self.payload = payload
    }

    public static func ack(seq: UInt8) -> GBTransportFrame {
        GBTransportFrame(
            flag: GBTransportFlag(isExtended: false, isReliable: true, type: GBReliableFrameType.ack.rawValue),
            seq: seq
        )
    }

    public static func reliable(type: GBReliableFrameType, seq: UInt8, payload: Data) -> GBTransportFrame {
        GBTransportFrame(
            flag: GBTransportFlag(isExtended: false, isReliable: true, type: type.rawValue),
            seq: seq,
            payload: payload
        )
    }

    public static func unreliable(payload: Data) -> GBTransportFrame {
        GBTransportFrame(
            flag: GBTransportFlag(isExtended: false, isReliable: false, type: GBUnreliableFrameType.data.rawValue),
            payload: payload
        )
    }

    public static func syncRequest() -> GBTransportFrame {
        GBTransportFrame(
            flag: GBTransportFlag(isExtended: false, isReliable: false, type: GBUnreliableFrameType.syncRequest.rawValue)
        )
    }

    public static func syncResponse(params: GBTransportParams) -> GBTransportFrame {
        GBTransportFrame(
            flag: GBTransportFlag(isExtended: true, isReliable: false, type: GBUnreliableFrameType.syncResponse.rawValue),
            params: params
        )
    }

    public static func syncConfirm(params: GBTransportParams) -> GBTransportFrame {
        GBTransportFrame(
            flag: GBTransportFlag(isExtended: true, isReliable: false, type: GBUnreliableFrameType.syncConfirm.rawValue),
            params: params
        )
    }

    // MARK: Codec

    public func encoded() throws -> Data {
        guard flag.version == 0, flag.reserve == 0 else {
            throw GBTransportError.invalidFrame("保留版本或保留位非零")
        }
        if flag.isReliable, seq == nil {
            throw GBTransportError.invalidFrame("可靠帧缺少 SEQ")
        }
        var optionBytes = Data()
        if let params {
            optionBytes.append(GBTransportConstants.transParamsOptionType)
            optionBytes.append(UInt8(GBTransportConstants.transParamsLength))
            optionBytes.append(params.encoded())
        }
        guard optionBytes.count <= Int(UInt16.max) else {
            throw GBTransportError.invalidFrame("Option 区域过长")
        }
        var body = Data()
        if flag.isExtended {
            let otl = UInt16(optionBytes.count)
            body.append(UInt8(truncatingIfNeeded: otl))
            body.append(UInt8(truncatingIfNeeded: otl >> 8))
            body.append(optionBytes)
        }
        body.append(payload)
        guard body.count <= Int(UInt16.max) else {
            throw GBTransportError.invalidFrame("帧长度超出 65535")
        }

        var out = Data()
        out.append(flag.rawValue)
        if flag.isReliable {
            guard let seq else { throw GBTransportError.invalidFrame("可靠帧缺少 SEQ") }
            out.append(seq)
        }
        let length = UInt16(body.count)
        out.append(UInt8(truncatingIfNeeded: length))
        out.append(UInt8(truncatingIfNeeded: length >> 8))
        out.append(body)
        return out
    }

    public static func decode(_ data: Data) throws -> GBTransportFrame {
        var reader = ByteReader(data)
        let rawFlag = try reader.readUInt8()
        let flag = GBTransportFlag(raw: rawFlag)
        guard flag.version == 0, flag.reserve == 0 else {
            throw GBTransportError.invalidFrame("保留版本或保留位非零")
        }
        var seq: UInt8?
        if flag.isReliable {
            seq = try reader.readUInt8()
        }
        let length = Int(try reader.readUInt16LE())
        guard reader.remaining == length else {
            throw GBTransportError.invalidFrame("Length 与剩余字节不匹配")
        }
        var params: GBTransportParams?
        if flag.isExtended {
            let otl = Int(try reader.readUInt16LE())
            guard otl <= reader.remaining else {
                throw GBTransportError.invalidFrame("OTL 超出帧长")
            }
            let optionData = try reader.readBytes(otl)
            let options = try GenericTLV8.decode(optionData)
            for (type, value) in options where type == GBTransportConstants.transParamsOptionType {
                if let decoded = GBTransportParams.decode(value) {
                    params = decoded
                }
            }
        }
        let payload = reader.readRemaining()
        return GBTransportFrame(flag: flag, seq: seq, params: params, payload: payload)
    }
}

public enum GBTransportError: Error, Equatable, CustomStringConvertible {
    case invalidFrame(String)
    case notSynced
    case messageTooLarge(Int, limit: Int)
    case invalidState(String)

    public var description: String {
        switch self {
        case .invalidFrame(let reason): return "传输帧非法：\(reason)"
        case .notSynced: return "可靠传输尚未完成参数同步"
        case .messageTooLarge(let size, let limit): return "消息长度 \(size) 超过上限 \(limit)"
        case .invalidState(let reason): return "传输状态非法：\(reason)"
        }
    }
}
