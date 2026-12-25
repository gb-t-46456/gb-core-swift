import Foundation
import CryptoKit
import CommonCrypto

/// Key derivation helpers used by the GB protocol: HMAC-SHA256, HKDF-SHA256
/// (RFC 5869) and PBKDF2-HMAC-SHA256 (RFC 8018).
///
/// HMAC/HKDF come from CryptoKit; PBKDF2 has no CryptoKit equivalent, so it is
/// backed by the system CommonCrypto implementation.
public enum GBKDF {

    // MARK: HMAC

    public static func hmacSHA256(key: Data, message: Data) -> Data {
        let mac = HMAC<SHA256>.authenticationCode(for: message, using: SymmetricKey(data: key))
        return Data(mac)
    }

    // MARK: HKDF

    /// HKDF-SHA256 as specified by RFC 5869.
    ///
    /// An empty `salt` is the RFC default (32 zero bytes), used by the GB
    /// session/auth key derivation when the salt is empty.
    public static func hkdfSHA256(
        inputKeyMaterial: Data,
        salt: Data = Data(),
        info: Data = Data(),
        outputByteCount: Int
    ) -> Data {
        let hashLength = 32
        precondition(outputByteCount > 0)
        precondition(outputByteCount <= 255 * hashLength, "HKDF output too long")

        // RFC 5869 §2.2: if no salt is provided, use HashLen zeros.
        let effectiveSalt = salt.isEmpty ? Data(repeating: 0, count: hashLength) : salt
        let pseudoRandomKey = hmacSHA256(key: effectiveSalt, message: inputKeyMaterial)

        var output = Data()
        var previous = Data()
        var counter: UInt8 = 1
        while output.count < outputByteCount {
            var input = Data()
            input.append(previous)
            input.append(info)
            input.append(counter)
            previous = hmacSHA256(key: pseudoRandomKey, message: input)
            output.append(previous)
            counter &+= 1
        }
        return output.prefix(outputByteCount)
    }

    // MARK: PBKDF2

    /// PBKDF2-HMAC-SHA256. GB PAKE uses this to derive password values from
    /// the 11-digit passcode and PBKDF salt/iterations.
    public static func pbkdf2SHA256(
        password: Data,
        salt: Data,
        iterations: Int,
        keyByteCount: Int
    ) -> Data {
        precondition(iterations > 0, "iterations must be positive")
        precondition(keyByteCount > 0, "key length must be positive")

        var derived = [UInt8](repeating: 0, count: keyByteCount)
        let status = password.withUnsafeBytes { passwordBuffer in
            salt.withUnsafeBytes { saltBuffer in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    passwordBuffer.bindMemory(to: Int8.self).baseAddress,
                    password.count,
                    saltBuffer.bindMemory(to: UInt8.self).baseAddress,
                    salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                    UInt32(iterations),
                    &derived,
                    keyByteCount
                )
            }
        }
        precondition(status == kCCSuccess, "PBKDF2 failed with status \(status)")
        return Data(derived)
    }

    // MARK: Utilities

    /// Cryptographically random bytes (CryptoKit's system RNG).
    public static func randomBytes(_ count: Int) -> Data {
        var generator = SystemRandomNumberGenerator()
        return Data((0..<count).map { _ in UInt8.random(in: 0...255, using: &generator) })
    }
}
