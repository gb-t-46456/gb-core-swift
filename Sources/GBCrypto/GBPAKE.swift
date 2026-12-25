import Foundation
import CryptoKit

/// GB SPAKE2+ (Part 1 section 8.5.3.3.1).
///
/// The responder / verifier side lives on the device. The prover helpers are
/// included so tests (and future controller tooling) can run the complete
/// exchange without an external implementation.
public enum GBPAKE {
    public static let contextLabel = Data("<GB IISH PAKE V1>".utf8)
    public static let keyDerivationLabel = Data("<GB IISH PAKE KD v1>".utf8)
    public static let confirmationKeysInfo = Data("ConfirmationKeys".utf8)

    public static let noOOBPasscode = Data("GB IISH PAKE NO-OOB V1".utf8)
    public static let noOOBSalt = Data("GB-IISH-NOOOB-V1".utf8)
    public static let noOOIterations = 1000
    public static let noOOBw0Hex = "66e5901554677ace9da41b65dd5b00c3f1ae6c1e6702028e1d99ed8ef51f6f6f"
    public static let noOOBLCompressedHex = "03bbc02ee2f1598273c35cf8211b89ec1d8da522d70053eefd8722d6d17376dd0d"

    public struct Verifier: Sendable, Equatable {
        public let w0: UInt256
        public let l: P256Point

        public init(w0: UInt256, l: P256Point) {
            self.w0 = w0
            self.l = l
        }

        public var w0Bytes: Data { Data(w0.bigEndianBytes) }
    }

    public struct VerifierParameters: Sendable, Equatable {
        public let salt: Data
        public let iterations: Int
        public init(salt: Data, iterations: Int) {
            self.salt = salt
            self.iterations = iterations
        }
    }

    public struct ResponderRound2: Sendable, Equatable {
        /// Compressed pB (33 bytes), as carried on the wire.
        public let pBCompressed: Data
        /// Uncompressed pB (65 bytes), used in HMAC/transcript.
        public let pBUncompressed: Data
        public let cB: Data
        public let kae: Data
    }

    public struct ProverRound1: Sendable, Equatable {
        public let pACompressed: Data
        public let pAUncompressed: Data
        public let x: UInt256
        public let w0: UInt256
        public let w1: UInt256
    }

    public struct ProverRound2: Sendable, Equatable {
        public let cA: Data
        public let kae: Data
    }

    // MARK: PBKDF / verifier

    public static func derivePasswordValues(passcode: Data, salt: Data, iterations: Int) -> (w0: UInt256, w1: UInt256) {
        let derived = GBKDF.pbkdf2SHA256(
            password: passcode,
            salt: salt,
            iterations: iterations,
            keyByteCount: 80
        )
        let bytes = [UInt8](derived)
        let w0 = reduceBigEndian(Array(bytes[0..<40]), modulus: P256.order)
        let w1 = reduceBigEndian(Array(bytes[40..<80]), modulus: P256.order)
        return (w0, w1)
    }

    public static func deriveVerifier(passcode: Data, salt: Data, iterations: Int) -> Verifier {
        let (w0, w1) = derivePasswordValues(passcode: passcode, salt: salt, iterations: iterations)
        return Verifier(w0: w0, l: P256.multiply(P256.generator, w1))
    }

    public static func noOOBVerifier() -> Verifier {
        // Derived from the published NoOOB constants; verified by unit tests.
        deriveVerifier(passcode: noOOBPasscode, salt: noOOBSalt, iterations: noOOIterations)
    }

    public static func noOOBConstantsVerifier() throws -> Verifier {
        Verifier(
            w0: UInt256(hex: noOOBw0Hex),
            l: try P256.decode(Data(hex: noOOBLCompressedHex)!)
        )
    }

    // MARK: Context / transcript

    public static func context(pbkdfRequestPayload: Data, pbkdfResponsePayload: Data) -> Data {
        var hasher = SHA256()
        hasher.update(data: contextLabel)
        hasher.update(data: pbkdfRequestPayload)
        hasher.update(data: pbkdfResponsePayload)
        return Data(hasher.finalize())
    }

    public static func transcriptHash(
        context: Data,
        pAUncompressed: Data,
        pBUncompressed: Data,
        zPoint: Data,
        vPoint: Data,
        w0: UInt256
    ) -> Data {
        var hasher = SHA256()
        func absorb(_ data: Data) {
            var length = UInt64(data.count)
            for _ in 0..<8 {
                hasher.update(data: Data([UInt8(truncatingIfNeeded: length)]))
                length >>= 8
            }
            hasher.update(data: data)
        }
        absorb(context)
        absorb(Data()) // empty prover identity
        absorb(Data()) // empty verifier identity
        absorb(P256.encodeUncompressed(P256.spakeM))
        absorb(P256.encodeUncompressed(P256.spakeN))
        absorb(pAUncompressed)
        absorb(pBUncompressed)
        absorb(zPoint)
        absorb(vPoint)
        absorb(Data(w0.bigEndianBytes))
        return Data(hasher.finalize())
    }

    public static func confirmationKeys(kae: Data) -> (kca: Data, kcb: Data) {
        precondition(kae.count >= 32)
        let ka = kae.prefix(16)
        let material = GBKDF.hkdfSHA256(inputKeyMaterial: Data(ka), info: confirmationKeysInfo, outputByteCount: 32)
        return (Data(material.prefix(16)), Data(material.suffix(16)))
    }

    public static func keyDerivationMaterial(ke: Data) -> (i2rKey: Data, r2iKey: Data, attestationChallenge: Data) {
        precondition(ke.count >= 16)
        let material = GBKDF.hkdfSHA256(inputKeyMaterial: Data(ke.prefix(16)), info: keyDerivationLabel, outputByteCount: 48)
        let bytes = [UInt8](material)
        return (Data(bytes[0..<16]), Data(bytes[16..<32]), Data(bytes[32..<48]))
    }

    // MARK: Responder (device) side

    /// Device side round two: consumes pA (compressed or uncompressed) and
    /// produces pB, cB and the shared `kae = Ka || Ke`.
    public static func respond(
        verifier: Verifier,
        pA: Data,
        y: UInt256,
        context: Data
    ) throws -> ResponderRound2 {
        let pointA = try P256.decode(pA)
        guard !pointA.isInfinity else { throw P256Error.invalidPoint("pA is infinity") }
        let pAUncompressed = P256.encodeUncompressed(pointA)
        let yPoint = P256.add(P256.multiply(P256.generator, y), P256.multiply(P256.spakeN, verifier.w0))
        let pBCompressed = P256.encodeCompressed(yPoint)
        let pBUncompressed = P256.encodeUncompressed(yPoint)

        let unblindedA = P256.subtract(pointA, P256.multiply(P256.spakeM, verifier.w0))
        let zPoint = P256.encodeUncompressed(P256.multiply(unblindedA, y))
        let vPoint = P256.encodeUncompressed(P256.multiply(verifier.l, y))

        let kae = transcriptHash(
            context: context,
            pAUncompressed: pAUncompressed,
            pBUncompressed: pBUncompressed,
            zPoint: zPoint,
            vPoint: vPoint,
            w0: verifier.w0
        )
        let (_, kcb) = confirmationKeys(kae: kae)
        let cB = GBKDF.hmacSHA256(key: kcb, message: pAUncompressed)
        return ResponderRound2(pBCompressed: pBCompressed, pBUncompressed: pBUncompressed, cB: cB, kae: kae)
    }

    public static func verifyProverConfirmation(kae: Data, pBUncompressed: Data, cA: Data) -> Bool {
        let (kca, _) = confirmationKeys(kae: kae)
        let expected = GBKDF.hmacSHA256(key: kca, message: pBUncompressed)
        guard expected.count == cA.count else { return false }
        var diff: UInt8 = 0
        for i in 0..<expected.count { diff |= expected[i] ^ cA[i] }
        return diff == 0
    }

    // MARK: Prover (tests / controller) side

    public static func proverRound1(w0: UInt256, w1: UInt256, x: UInt256) -> ProverRound1 {
        let xPoint = P256.multiply(P256.generator, x)
        let pA = P256.add(xPoint, P256.multiply(P256.spakeM, w0))
        return ProverRound1(
            pACompressed: P256.encodeCompressed(pA),
            pAUncompressed: P256.encodeUncompressed(pA),
            x: x, w0: w0, w1: w1
        )
    }

    public static func proverRound2(
        round1: ProverRound1,
        pB: Data,
        cB: Data,
        context: Data
    ) throws -> ProverRound2 {
        let pointB = try P256.decode(pB)
        guard !pointB.isInfinity else { throw P256Error.invalidPoint("pB is infinity") }
        let pBUncompressed = P256.encodeUncompressed(pointB)
        let unblindedB = P256.subtract(pointB, P256.multiply(P256.spakeN, round1.w0))
        let zPoint = P256.encodeUncompressed(P256.multiply(unblindedB, round1.x))
        let vPoint = P256.encodeUncompressed(P256.multiply(unblindedB, round1.w1))
        let kae = transcriptHash(
            context: context,
            pAUncompressed: round1.pAUncompressed,
            pBUncompressed: pBUncompressed,
            zPoint: zPoint,
            vPoint: vPoint,
            w0: round1.w0
        )
        let (kca, kcb) = confirmationKeys(kae: kae)
        let expectedCB = GBKDF.hmacSHA256(key: kcb, message: round1.pAUncompressed)
        guard constantTimeEqual(expectedCB, cB) else { throw GBPAKEConfirmError.confirmationFailed }
        let cA = GBKDF.hmacSHA256(key: kca, message: pBUncompressed)
        return ProverRound2(cA: cA, kae: kae)
    }

    // MARK: Helpers

    static func reduceBigEndian(_ bytes: [UInt8], modulus: PrimeModulus) -> UInt256 {
        var acc = UInt256.zero
        for byte in bytes {
            for _ in 0..<8 { acc = modulus.add(acc, acc) }
            acc = modulus.add(acc, UInt256(UInt64(byte)))
        }
        return acc
    }

    static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for index in 0..<a.count { diff |= a[index] ^ b[index] }
        return diff == 0
    }
}

public enum GBPAKEConfirmError: Error, Equatable {
    case confirmationFailed
}

/// Small cryptographic convenience wrappers used throughout the stack.
public enum GBCrypto {
    public static func randomBytes(_ count: Int) -> Data {
        var generator = SystemRandomNumberGenerator()
        return Data((0..<count).map { _ in UInt8.random(in: 0...255, using: &generator) })
    }

    public static func sha256(_ data: Data) -> Data {
        Data(SHA256.hash(data: data))
    }

    /// AES-128-CCM with 8-byte MIC for IP/UDP sessions.
    public static func seal(_ plaintext: Data, key: Data, nonce: Data, aad: Data = Data(), micLength: Int = 8) throws -> Data {
        try GBAESCCM.seal(plaintext: plaintext, nonce: nonce, aad: aad, key: key, micLength: micLength)
    }

    public static func open(_ ciphertext: Data, key: Data, nonce: Data, aad: Data = Data(), micLength: Int = 8) throws -> Data? {
        try GBAESCCM.open(ciphertext: ciphertext, nonce: nonce, aad: aad, key: key, micLength: micLength)
    }

    public static func hmac(key: Data, message: Data) -> Data {
        GBKDF.hmacSHA256(key: key, message: message)
    }

    public static func hkdf(ikm: Data, salt: Data = Data(), info: Data = Data(), length: Int) -> Data {
        GBKDF.hkdfSHA256(inputKeyMaterial: ikm, salt: salt, info: info, outputByteCount: length)
    }
}
