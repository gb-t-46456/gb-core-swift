import Foundation
import CommonCrypto

/// AES-128 in ECB mode, used only as the block primitive behind AES-CCM's
/// CMAC and counter modes. ECB is never exposed as an encryption scheme.
public struct AES128ECB {
    private let key: [UInt8]

    public init(key: Data) {
        precondition(key.count == 16, "AES-128 requires a 16-byte key")
        self.key = [UInt8](key)
    }

    /// Encrypts a whole number of 16-byte blocks, without padding.
    public func encryptBlocks(_ input: [UInt8]) -> [UInt8] {
        precondition(input.count % 16 == 0, "input must be block aligned")
        if input.isEmpty { return [] }

        var output = [UInt8](repeating: 0, count: input.count)
        var moved = 0
        let inputCount = input.count
        let keyCount = key.count
        let status = key.withUnsafeBytes { keyBuffer in
            input.withUnsafeBytes { inputBuffer in
                output.withUnsafeMutableBytes { outputBuffer in
                    CCCrypt(
                        CCOperation(kCCEncrypt),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionECBMode), // no padding option => no padding
                        keyBuffer.baseAddress,
                        keyCount,
                        nil,
                        inputBuffer.baseAddress,
                        inputCount,
                        outputBuffer.baseAddress,
                        inputCount,
                        &moved
                    )
                }
            }
        }
        precondition(status == kCCSuccess && moved == inputCount, "AES-ECB failed with status \(status)")
        return output
    }

    public func encryptBlock(_ block: [UInt8]) -> [UInt8] {
        precondition(block.count == 16)
        return encryptBlocks(block)
    }
}

/// AES-CCM* authenticated encryption, as used by the GB secure channel:
/// configurable MIC length (8 or 16 bytes), 13-byte nonce, arbitrary AAD.
///
/// Implemented directly from RFC 3610 on top of the AES-ECB block primitive.
/// Ciphertext output is `ciphertext || tag`.
public enum GBAESCCM {

    public static let defaultMICLength = 16

    public enum CCMError: Error, Equatable, CustomStringConvertible {
        case authenticationFailed
        case invalidNonce(Int)
        case invalidMICLength(Int)
        case messageTooLong

        public var description: String {
            switch self {
            case .authenticationFailed: return "AES-CCM MIC 校验失败"
            case let .invalidNonce(length): return "AES-CCM nonce 长度非法：\(length)"
            case let .invalidMICLength(length): return "AES-CCM MIC 长度非法：\(length)"
            case .messageTooLong: return "AES-CCM 明文超出 nonce 允许的长度"
            }
        }
    }

    /// Encrypts and authenticates, returning `ciphertext || tag(micLength)`.
    public static func seal(
        plaintext: Data,
        nonce: Data,
        aad: Data,
        key: Data,
        micLength: Int = defaultMICLength
    ) throws -> Data {
        let context = try makeContext(plaintextLength: plaintext.count, nonce: nonce, aad: aad, key: key, micLength: micLength)
        let ciphertext = xorWithKeystream(plaintext, nonce: nonce, block: context.aes)
        let mac = computeMAC(plaintext: plaintext, nonce: nonce, aad: aad, aes: context.aes, micLength: micLength)
        let s0 = context.aes.encryptBlock(counterBlock(index: 0, nonce: nonce))
        var tag = [UInt8](repeating: 0, count: micLength)
        for index in 0..<micLength {
            tag[index] = mac[index] ^ s0[index]
        }
        var output = ciphertext
        output.append(contentsOf: tag)
        return output
    }

    /// Verifies and decrypts; returns `nil` when the MIC does not match.
    public static func open(
        ciphertext: Data,
        nonce: Data,
        aad: Data,
        key: Data,
        micLength: Int = defaultMICLength
    ) throws -> Data? {
        guard ciphertext.count >= micLength else { return nil }
        let payload = ciphertext.prefix(ciphertext.count - micLength)
        let tag = [UInt8](ciphertext.suffix(micLength))

        let context = try makeContext(plaintextLength: payload.count, nonce: nonce, aad: aad, key: key, micLength: micLength)
        let plaintext = xorWithKeystream(payload, nonce: nonce, block: context.aes)
        let mac = computeMAC(plaintext: plaintext, nonce: nonce, aad: aad, aes: context.aes, micLength: micLength)
        let s0 = context.aes.encryptBlock(counterBlock(index: 0, nonce: nonce))

        var difference: UInt8 = 0
        for index in 0..<micLength {
            difference |= tag[index] ^ (mac[index] ^ s0[index])
        }
        return difference == 0 ? plaintext : nil
    }

    // MARK: Internals

    private struct Context {
        let aes: AES128ECB
    }

    private static func makeContext(
        plaintextLength: Int,
        nonce: Data,
        aad: Data,
        key: Data,
        micLength: Int
    ) throws -> Context {
        guard (7...13).contains(nonce.count) else {
            throw CCMError.invalidNonce(nonce.count)
        }
        guard [4, 6, 8, 10, 12, 14, 16].contains(micLength) else {
            throw CCMError.invalidMICLength(micLength)
        }
        let lengthFieldSize = 15 - nonce.count
        if lengthFieldSize < 8 && plaintextLength >= (1 << (8 * lengthFieldSize)) {
            throw CCMError.messageTooLong
        }
        return Context(aes: AES128ECB(key: key))
    }

    /// B0 = flags || nonce || message length (big-endian, L bytes).
    private static func b0(plaintextLength: Int, nonce: Data, aad: Data, micLength: Int) -> [UInt8] {
        let lengthFieldSize = 15 - nonce.count
        var flags: UInt8 = 0
        if !aad.isEmpty { flags |= 0x40 }
        flags |= UInt8((micLength - 2) / 2) << 3
        flags |= UInt8(lengthFieldSize - 1)

        var block = [UInt8](repeating: 0, count: 16)
        block[0] = flags
        for (index, byte) in nonce.enumerated() {
            block[1 + index] = byte
        }
        var length = plaintextLength
        for index in stride(from: 15, through: 16 - lengthFieldSize, by: -1) {
            block[index] = UInt8(truncatingIfNeeded: length)
            length >>= 8
        }
        return block
    }

    /// RFC 3610 §2.2: AAD is prefixed with its length and zero-padded.
    private static func encodedAAD(_ aad: Data) -> [UInt8] {
        guard !aad.isEmpty else { return [] }
        var encoded = [UInt8]()
        if aad.count < 0xFF00 {
            encoded.append(UInt8((aad.count >> 8) & 0xFF))
            encoded.append(UInt8(aad.count & 0xFF))
        } else if aad.count <= 0xFFFF_FFFF {
            encoded.append(contentsOf: [0xFF, 0xFE])
            for shift in stride(from: 24, through: 0, by: -8) {
                encoded.append(UInt8((UInt32(aad.count) >> UInt32(shift)) & 0xFF))
            }
        } else {
            encoded.append(contentsOf: [0xFF, 0xFF])
            let count = UInt64(aad.count)
            for shift in stride(from: 56, through: 0, by: -8) {
                encoded.append(UInt8((count >> UInt64(shift)) & 0xFF))
            }
        }
        encoded.append(contentsOf: aad)
        while encoded.count % 16 != 0 {
            encoded.append(0)
        }
        return encoded
    }

    private static func computeMAC(
        plaintext: Data,
        nonce: Data,
        aad: Data,
        aes: AES128ECB,
        micLength: Int
    ) -> [UInt8] {
        var mac = [UInt8](repeating: 0, count: 16)
        mac = aes.encryptBlock(xor(mac, b0(plaintextLength: plaintext.count, nonce: nonce, aad: aad, micLength: micLength)))

        let aadBlocks = encodedAAD(aad)
        for offset in stride(from: 0, to: aadBlocks.count, by: 16) {
            mac = aes.encryptBlock(xor(mac, Array(aadBlocks[offset..<(offset + 16)])))
        }

        let bytes = [UInt8](plaintext)
        for offset in stride(from: 0, to: bytes.count, by: 16) {
            var block = [UInt8](repeating: 0, count: 16)
            let end = min(offset + 16, bytes.count)
            block.replaceSubrange(0..<(end - offset), with: bytes[offset..<end])
            mac = aes.encryptBlock(xor(mac, block))
        }
        return mac
    }

    /// A_i = flags(L-1) || nonce || counter (L bytes, big-endian).
    private static func counterBlock(index: Int, nonce: Data) -> [UInt8] {
        let lengthFieldSize = 15 - nonce.count
        var block = [UInt8](repeating: 0, count: 16)
        block[0] = UInt8(lengthFieldSize - 1)
        for (offset, byte) in nonce.enumerated() {
            block[1 + offset] = byte
        }
        var value = index
        for position in stride(from: 15, through: 16 - lengthFieldSize, by: -1) {
            block[position] = UInt8(truncatingIfNeeded: value)
            value >>= 8
        }
        return block
    }

    /// Encrypts/decrypts data by XORing with the CTR keystream starting at A_1.
    /// CCM uses the same operation in both directions.
    private static func xorWithKeystream(_ data: Data, nonce: Data, block aes: AES128ECB) -> Data {
        let bytes = [UInt8](data)
        if bytes.isEmpty { return Data() }

        var output = [UInt8](repeating: 0, count: bytes.count)
        var counter = 1
        var offset = 0
        while offset < bytes.count {
            let keystream = aes.encryptBlock(counterBlock(index: counter, nonce: nonce))
            let blockEnd = min(offset + 16, bytes.count)
            for index in offset..<blockEnd {
                output[index] = bytes[index] ^ keystream[index - offset]
            }
            offset = blockEnd
            counter += 1
        }
        return Data(output)
    }

    private static func xor(_ lhs: [UInt8], _ rhs: [UInt8]) -> [UInt8] {
        precondition(lhs.count == 16 && rhs.count == 16)
        var result = [UInt8](repeating: 0, count: 16)
        for index in 0..<16 {
            result[index] = lhs[index] ^ rhs[index]
        }
        return result
    }
}
