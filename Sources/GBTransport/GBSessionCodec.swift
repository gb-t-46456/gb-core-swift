import Foundation
import GBCodec
import GBCrypto

/// SessionFlag bits (Part 1 §7.1.3.3).
public struct GBSessionFlag: OptionSet, Equatable, Sendable {
    public let rawValue: UInt8

    public init(rawValue: UInt8) {
        self.rawValue = rawValue
    }

    public static let encrypted = GBSessionFlag(rawValue: 1 << 0)
    public static let hasSrcDID = GBSessionFlag(rawValue: 1 << 1)
    public static let group = GBSessionFlag(rawValue: 1 << 2)
    public static let hasDstDID = GBSessionFlag(rawValue: 1 << 3)
}

/// Plaintext / decrypted security session layer frame (§7.1.3.2).
public struct GBSessionFrame: Equatable, Sendable {
    public var flag: GBSessionFlag
    /// Wire SessionID (the peer's session identifier for unicast encrypted frames).
    public var sessionID: UInt16?
    public var msgID: UInt32?
    public var srcDID: Data?
    public var dstDID: Data?
    public var payload: Data

    public init(
        flag: GBSessionFlag,
        sessionID: UInt16? = nil,
        msgID: UInt32? = nil,
        srcDID: Data? = nil,
        dstDID: Data? = nil,
        payload: Data
    ) {
        self.flag = flag
        self.sessionID = sessionID
        self.msgID = msgID
        self.srcDID = srcDID
        self.dstDID = dstDID
        self.payload = payload
    }
}

public enum GBSessionCodec {

    public static let didLength = 11
    public static let sessionIDLength = 2
    public static let msgIDLength = 4
    public static let ipMICLength = 8
    /// Non-IP (BLE/SLE) encrypted session frames use a 4-byte MIC (§8.8.3.3).
    public static let nonIPMICLength = 4

    // MARK: Unencrypted (association / session establishment)

    public static func encodePlain(_ frame: GBSessionFrame) throws -> Data {
        guard !frame.flag.contains(.encrypted) else {
            throw GBSessionError.invalidFrame("明文帧不应置 ENC 位")
        }
        try validateFlag(frame.flag)
        var out = Data([frame.flag.rawValue])
        if let src = frame.srcDID {
            guard src.count == didLength else { throw GBSessionError.invalidFrame("SrcDID 必须为 11 字节") }
            out.append(src)
        }
        if let dst = frame.dstDID {
            guard dst.count == didLength else { throw GBSessionError.invalidFrame("DstDID 必须为 11 字节") }
            out.append(dst)
        }
        out.append(frame.payload)
        return out
    }

    public static func decodePlain(_ data: Data) throws -> GBSessionFrame {
        var reader = ByteReader(data)
        let rawFlag = try reader.readUInt8()
        let flag = GBSessionFlag(rawValue: rawFlag)
        try validateFlag(flag)
        guard !flag.contains(.encrypted) else {
            throw GBSessionError.invalidFrame("加密帧需使用会话密钥解析")
        }
        var src: Data?
        var dst: Data?
        if flag.contains(.hasSrcDID) {
            src = try reader.readBytes(didLength)
        }
        if flag.contains(.hasDstDID) {
            dst = try reader.readBytes(didLength)
        }
        return GBSessionFrame(flag: flag, srcDID: src, dstDID: dst, payload: reader.readRemaining())
    }

    /// Parses only the outer envelope of an encrypted frame so the caller can
    /// pick the session key by wire SessionID before authenticating.
    public struct EncryptedEnvelope: Equatable, Sendable {
        public let flag: GBSessionFlag
        public let sessionID: UInt16
        public let messageHeader: Data
        public let ciphertextAndMIC: Data
    }

    public static func parseEncryptedEnvelope(_ data: Data) throws -> EncryptedEnvelope {
        var reader = ByteReader(data)
        let rawFlag = try reader.readUInt8()
        let flag = GBSessionFlag(rawValue: rawFlag)
        try validateFlag(flag)
        guard flag.contains(.encrypted) else {
            throw GBSessionError.invalidFrame("非加密帧")
        }
        let sessionID = try reader.readUInt16LE()
        let headerLength = (flag.contains(.hasSrcDID) ? didLength : 0)
            + (flag.contains(.hasDstDID) ? didLength : 0)
            + msgIDLength
        let header = try reader.readBytes(headerLength)
        let cipher = reader.readRemaining()
        return EncryptedEnvelope(flag: flag, sessionID: sessionID, messageHeader: header, ciphertextAndMIC: cipher)
    }

    static func validateFlag(_ flag: GBSessionFlag) throws {
        if flag.contains(.group) && !flag.contains(.hasDstDID) {
            throw GBSessionError.invalidFrame("Group_Flag=1 且 DstDID_Flag=0 为无效组合")
        }
        let raw = flag.rawValue
        if raw & 0xF0 != 0 {
            // Reserved bits 4..7.
            throw GBSessionError.invalidFrame("SessionFlag 保留位非零")
        }
    }
}

/// Session payload protection and header obfuscation (§8.8.3.3).
public struct GBSessionCipher: Sendable {
    public let sessionKey: Data
    public let localSessionID: UInt16
    public let peerSessionID: UInt16
    /// 0 when this endpoint initiated the session, 1 when it is the responder.
    public let localDirection: UInt8
    /// MIC length for encrypted session frames: 8 on IP bearers, 4 on
    /// BLE/SLE (§8.8.3.3). Association and session-establishment frames keep
    /// their fixed 8-byte MIC.
    public let micLength: Int

    public init(
        sessionKey: Data,
        localSessionID: UInt16,
        peerSessionID: UInt16,
        localDirection: UInt8,
        micLength: Int = GBSessionCodec.ipMICLength
    ) {
        precondition(sessionKey.count == 16)
        precondition(micLength == GBSessionCodec.ipMICLength || micLength == GBSessionCodec.nonIPMICLength)
        self.sessionKey = sessionKey
        self.localSessionID = localSessionID
        self.peerSessionID = peerSessionID
        self.localDirection = localDirection
        self.micLength = micLength
    }

    public var peerDirection: UInt8 { localDirection == 0 ? 1 : 0 }

    public var obfuscationKey: Data {
        GBKDF.hkdfSHA256(
            inputKeyMaterial: sessionKey,
            salt: Data(),
            info: Data("obfuscation".utf8),
            outputByteCount: 16
        )
    }

    public static func nonce(direction: UInt8, sessionFlag: UInt8, sessionID: UInt16, msgID: UInt32) -> Data {
        var nonce = Data()
        nonce.append(direction)
        nonce.append(sessionFlag)
        nonce.append(UInt8(truncatingIfNeeded: sessionID))
        nonce.append(UInt8(truncatingIfNeeded: sessionID >> 8))
        nonce.append(UInt8(truncatingIfNeeded: msgID))
        nonce.append(UInt8(truncatingIfNeeded: msgID >> 8))
        nonce.append(UInt8(truncatingIfNeeded: msgID >> 16))
        nonce.append(UInt8(truncatingIfNeeded: msgID >> 24))
        nonce.append(Data(repeating: 0, count: 4))
        return nonce
    }

    /// Encrypts `plaintext` and returns the complete wire frame.
    /// `flag` must not contain `.encrypted`; it is added automatically.
    public func seal(
        plaintext: Data,
        msgID: UInt32,
        flag: GBSessionFlag,
        srcDID: Data? = nil,
        dstDID: Data? = nil
    ) throws -> Data {
        guard msgID != 0 else { throw GBSessionError.invalidFrame("MsgID 0 为保留值") }
        var actualFlag = flag
        actualFlag.insert(.encrypted)
        try GBSessionCodec.validateFlag(actualFlag)

        let src = actualFlag.contains(.hasSrcDID) ? srcDID : nil
        let dst = actualFlag.contains(.hasDstDID) ? dstDID : nil
        if actualFlag.contains(.hasSrcDID) {
            guard let src, src.count == GBSessionCodec.didLength else {
                throw GBSessionError.invalidFrame("SrcDID 缺失或长度不为 11")
            }
        }
        if actualFlag.contains(.hasDstDID) {
            guard let dst, dst.count == GBSessionCodec.didLength else {
                throw GBSessionError.invalidFrame("DstDID 缺失或长度不为 11")
            }
        }

        var header = Data()
        header.appendLE(msgID)
        if let src { header.append(src) }
        if let dst { header.append(dst) }

        let aad = (src ?? Data()) + (dst ?? Data())
        let nonce = GBSessionCipher.nonce(
            direction: localDirection,
            sessionFlag: actualFlag.rawValue,
            sessionID: peerSessionID,
            msgID: msgID
        )
        let cipher = try GBCrypto.seal(plaintext, key: sessionKey, nonce: nonce, aad: aad, micLength: micLength)
        let obfuscated = GBSessionCipher.obfuscate(header: header, key: obfuscationKey, pseudonym: cipher)

        var out = Data([actualFlag.rawValue])
        out.appendLE(peerSessionID)
        out.append(obfuscated)
        out.append(cipher)
        return out
    }

    /// Decrypts an encrypted frame. MIC is verified before replay checks; the
    /// caller must enforce MsgID monotonicity after this returns.
    public func open(_ wire: Data) throws -> GBSessionFrame {
        let envelope = try GBSessionCodec.parseEncryptedEnvelope(wire)
        guard envelope.sessionID == localSessionID else {
            throw GBSessionError.unknownSession(envelope.sessionID)
        }
        let header = GBSessionCipher.deobfuscate(
            header: envelope.messageHeader,
            key: obfuscationKey,
            pseudonym: envelope.ciphertextAndMIC
        )
        var reader = ByteReader(header)
        let msgID = try reader.readUInt32LE()
        var src: Data?
        var dst: Data?
        if envelope.flag.contains(.hasSrcDID) { src = try reader.readBytes(GBSessionCodec.didLength) }
        if envelope.flag.contains(.hasDstDID) { dst = try reader.readBytes(GBSessionCodec.didLength) }

        let aad = (src ?? Data()) + (dst ?? Data())
        let nonce = GBSessionCipher.nonce(
            direction: peerDirection,
            sessionFlag: envelope.flag.rawValue,
            sessionID: envelope.sessionID,
            msgID: msgID
        )
        guard let plaintext = try GBCrypto.open(
            envelope.ciphertextAndMIC,
            key: sessionKey,
            nonce: nonce,
            aad: aad,
            micLength: micLength
        ) else {
            throw GBSessionError.authenticationFailed
        }
        guard msgID != 0 else {
            throw GBSessionError.invalidFrame("MsgID 0 为保留值")
        }
        return GBSessionFrame(
            flag: envelope.flag,
            sessionID: envelope.sessionID,
            msgID: msgID,
            srcDID: src,
            dstDID: dst,
            payload: plaintext
        )
    }

    // MARK: Header obfuscation

    static func iv(pseudonym: Data) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 15)
        let source = [UInt8](pseudonym.prefix(15))
        bytes.replaceSubrange(0..<source.count, with: source)
        return bytes
    }

    static func mask(key: Data, pseudonym: Data, length: Int) -> [UInt8] {
        guard length > 0 else { return [] }
        let aes = AES128ECB(key: key)
        let iv = iv(pseudonym: pseudonym)
        var output: [UInt8] = []
        var blockIndex = 0
        while output.count < length {
            precondition(blockIndex < 256)
            var block = [UInt8](repeating: 0, count: 16)
            block[0] = UInt8(blockIndex)
            block.replaceSubrange(1..<16, with: iv)
            output.append(contentsOf: aes.encryptBlock(block))
            blockIndex += 1
        }
        return Array(output.prefix(length))
    }

    static func obfuscate(header: Data, key: Data, pseudonym: Data) -> Data {
        let bytes = [UInt8](header)
        let maskBytes = mask(key: key, pseudonym: pseudonym, length: bytes.count)
        var out = [UInt8](repeating: 0, count: bytes.count)
        for index in 0..<bytes.count { out[index] = bytes[index] ^ maskBytes[index] }
        return Data(out)
    }

    static func deobfuscate(header: Data, key: Data, pseudonym: Data) -> Data {
        obfuscate(header: header, key: key, pseudonym: pseudonym)
    }
}

public enum GBSessionError: Error, Equatable, CustomStringConvertible {
    case invalidFrame(String)
    case unknownSession(UInt16)
    case authenticationFailed

    public var description: String {
        switch self {
        case .invalidFrame(let reason): return "会话帧非法：\(reason)"
        case .unknownSession(let id): return "未知会话标识：\(id)"
        case .authenticationFailed: return "会话消息认证失败"
        }
    }
}
