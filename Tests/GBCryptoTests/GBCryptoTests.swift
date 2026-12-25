import XCTest
@testable import GBCrypto

final class GBCryptoTests: XCTestCase {
    func testAESCCMRoundTripAndTamperDetection() throws {
        let key = Data(repeating: 0x11, count: 16)
        let nonce = Data([0x01]) + Data(repeating: 0, count: 11)
        let aad = Data("aad".utf8)
        let plaintext = Data("hello gb".utf8)

        let sealed = try GBCrypto.seal(plaintext, key: key, nonce: nonce, aad: aad, micLength: 8)
        XCTAssertEqual(sealed.count, plaintext.count + 8)
        XCTAssertEqual(try GBCrypto.open(sealed, key: key, nonce: nonce, aad: aad, micLength: 8), plaintext)

        var tampered = sealed
        tampered[0] ^= 0x01
        XCTAssertNil(try GBCrypto.open(tampered, key: key, nonce: nonce, aad: aad, micLength: 8))
        XCTAssertNil(try GBCrypto.open(sealed, key: key, nonce: nonce, aad: Data(), micLength: 8))
    }

    func testKDFAndCredentials() throws {
        let ikm = Data(repeating: 0x0B, count: 22)
        let salt = Data("salt".utf8)
        let info = Data("info".utf8)
        let okm = GBCrypto.hkdf(ikm: ikm, salt: salt, info: info, length: 42)
        XCTAssertEqual(okm.count, 42)
        // Determinism / info binding.
        XCTAssertEqual(okm, GBCrypto.hkdf(ikm: ikm, salt: salt, info: info, length: 42))
        XCTAssertNotEqual(okm, GBCrypto.hkdf(ikm: ikm, salt: salt, info: Data("other".utf8), length: 42))

        let credentials = try GBCredentials.loadBundled()
        XCTAssertEqual(credentials.certChainDER.count, 866)
        let signature = try credentials.signAttestation(nonce: Data(repeating: 0x02, count: 16), attestationChallenge: Data(repeating: 0x03, count: 16))
        XCTAssertEqual(signature.count, 64)
    }

    func testNoOOBConstantsMatchDerivedVerifier() throws {
        let published = try GBPAKE.noOOBConstantsVerifier()
        let derived = GBPAKE.noOOBVerifier()
        XCTAssertEqual(published.w0, derived.w0)
        XCTAssertEqual(P256.encodeCompressed(published.l), P256.encodeCompressed(derived.l))
        XCTAssertEqual(published.w0Bytes.hexString, GBPAKE.noOOBw0Hex)
        XCTAssertEqual(P256.encodeCompressed(published.l).hexString, GBPAKE.noOOBLCompressedHex)
    }

    func testPAKEFullHandshake() throws {
        let passcode = Data("12345678901".utf8)
        let salt = Data(repeating: 0x5A, count: 16)
        let verifier = GBPAKE.deriveVerifier(passcode: passcode, salt: salt, iterations: 1000)
        let (w0, w1) = GBPAKE.derivePasswordValues(passcode: passcode, salt: salt, iterations: 1000)
        let context = GBPAKE.context(
            pbkdfRequestPayload: Data(repeating: 0x01, count: 35),
            pbkdfResponsePayload: Data(repeating: 0x02, count: 66)
        )

        let x = UInt256(hex: "0000000000000000000000000000000000000000000000000000000000000007")
        let y = UInt256(hex: "000000000000000000000000000000000000000000000000000000000000000b")
        let round1 = GBPAKE.proverRound1(w0: w0, w1: w1, x: x)
        let responder = try GBPAKE.respond(verifier: verifier, pA: round1.pACompressed, y: y, context: context)
        let prover = try GBPAKE.proverRound2(
            round1: round1,
            pB: responder.pBCompressed,
            cB: responder.cB,
            context: context
        )
        XCTAssertEqual(prover.kae, responder.kae)
        XCTAssertTrue(
            GBPAKE.verifyProverConfirmation(
                kae: responder.kae,
                pBUncompressed: responder.pBUncompressed,
                cA: prover.cA
            )
        )

        var wrongCA = prover.cA
        wrongCA[0] ^= 0xFF
        XCTAssertFalse(
            GBPAKE.verifyProverConfirmation(
                kae: responder.kae,
                pBUncompressed: responder.pBUncompressed,
                cA: wrongCA
            )
        )

        // Both sides derive identical session/attestation material from Ke.
        let responderMaterial = GBPAKE.keyDerivationMaterial(ke: Data(responder.kae.suffix(16)))
        let proverMaterial = GBPAKE.keyDerivationMaterial(ke: Data(prover.kae.suffix(16)))
        XCTAssertEqual(responderMaterial.i2rKey, proverMaterial.i2rKey)
        XCTAssertEqual(responderMaterial.r2iKey, proverMaterial.r2iKey)
        XCTAssertEqual(responderMaterial.attestationChallenge, proverMaterial.attestationChallenge)
    }
}
