import Foundation
import CryptoKit
import GBCodec

/// Bundled simulator credentials: a self-signed test chain used for device
/// attestation. This is test material and must never be used on real products.
public struct GBCredentials: Sendable {
    public let certChainDER: Data
    public let deviceCertificatePEM: String
    public let intermediateCertificatePEM: String
    public let rootCertificatePEM: String
    public let devicePrivateKeyPEM: String

    public init(
        certChainDER: Data,
        deviceCertificatePEM: String,
        intermediateCertificatePEM: String,
        rootCertificatePEM: String,
        devicePrivateKeyPEM: String
    ) {
        self.certChainDER = certChainDER
        self.deviceCertificatePEM = deviceCertificatePEM
        self.intermediateCertificatePEM = intermediateCertificatePEM
        self.rootCertificatePEM = rootCertificatePEM
        self.devicePrivateKeyPEM = devicePrivateKeyPEM
    }

    public static func loadBundled() throws -> GBCredentials {
        guard let url = Bundle.module.url(forResource: "test_credentials", withExtension: "json") else {
            throw GBCredentialsError.missingResource
        }
        let data = try Data(contentsOf: url)
        let raw = try JSONSerialization.jsonObject(with: data) as? [String: String]
        guard let raw,
              let chainHex = raw["certChainDERHex"],
              let chain = Data(hex: chainHex),
              let devPEM = raw["deviceCertificatePEM"],
              let interPEM = raw["intermediateCertificatePEM"],
              let rootPEM = raw["rootCertificatePEM"],
              let keyPEM = raw["devicePrivateKeyPEM"] else {
            throw GBCredentialsError.invalidResource
        }
        return GBCredentials(
            certChainDER: chain,
            deviceCertificatePEM: devPEM,
            intermediateCertificatePEM: interPEM,
            rootCertificatePEM: rootPEM,
            devicePrivateKeyPEM: keyPEM
        )
    }

    /// ECDSA P-256 signature over an already-hashed 32-byte digest, returned as
    /// 64-byte raw `r || s` (big-endian).
    public func signDigest(_ digest: Data) throws -> Data {
        let scalar = try Self.privateScalar(fromPEM: devicePrivateKeyPEM)
        return try Self.sign(disgest: digest, privateScalar: scalar)
    }

    /// Signs `SHA256(nonce || attestationChallenge)` as required by AttestResp.
    public func signAttestation(nonce: Data, attestationChallenge: Data) throws -> Data {
        let digest = Data(SHA256.hash(data: nonce + attestationChallenge))
        return try signDigest(digest)
    }

    /// 64-byte uncompressed public key (`x || y`), matching CryptoKit's
    /// `rawRepresentation`.
    public var publicKeyRawRepresentation: Data? {
        guard let scalar = try? Self.privateScalar(fromPEM: devicePrivateKeyPEM) else { return nil }
        let point = P256.multiply(P256.generator, scalar)
        let uncompressed = P256.encodeUncompressed(point)
        return uncompressed.dropFirst()
    }

    // MARK: - ECDSA

    static func sign(disgest digest: Data, privateScalar d: UInt256) throws -> Data {
        guard !d.isZero, d < P256.order.modulus else {
            throw GBCredentialsError.invalidKey
        }
        var digestBytes = [UInt8](digest)
        if digestBytes.count > 32 { digestBytes = Array(digestBytes.prefix(32)) }
        while digestBytes.count < 32 { digestBytes.insert(0, at: 0) }
        let e = P256.order.reduceOnce(UInt256(bigEndian: digestBytes))

        for _ in 0..<128 {
            let k = UInt256(bigEndian: GBCrypto.randomBytes(32))
            guard !k.isZero, k < P256.order.modulus else { continue }
            let point = P256.multiply(P256.generator, k)
            let uncompressed = P256.encodeUncompressed(point)
            let x = UInt256(bigEndian: Array(uncompressed[1..<33]))
            let r = P256.order.reduceOnce(x)
            guard !r.isZero else { continue }
            let rd = P256.order.mul(r, d)
            let sum = P256.order.add(e, rd)
            let kInverse = P256.order.inverse(k)
            let s = P256.order.mul(kInverse, sum)
            guard !s.isZero else { continue }
            return Data(r.bigEndianBytes) + Data(s.bigEndianBytes)
        }
        throw GBCredentialsError.signingFailed
    }

    // MARK: - PEM / DER

    static func derBytes(fromPEM pem: String) throws -> [UInt8] {
        let lines = pem.split(whereSeparator: { $0.isNewline })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.hasPrefix("-----") && !$0.isEmpty }
        guard let data = Data(base64Encoded: lines.joined()) else {
            throw GBCredentialsError.invalidKey
        }
        return [UInt8](data)
    }

    static func privateScalar(fromPEM pem: String) throws -> UInt256 {
        let der = try derBytes(fromPEM: pem)
        guard let keyBytes = try extractSEC1PrivateKey(der) else {
            throw GBCredentialsError.invalidKey
        }
        guard keyBytes.count == 32 else { throw GBCredentialsError.invalidKey }
        return UInt256(bigEndian: keyBytes)
    }

    /// Parses SEC1 `ECPrivateKey` (and PKCS#8 wrapping one).
    private static func extractSEC1PrivateKey(_ der: [UInt8]) throws -> [UInt8]? {
        var reader = DERReader(bytes: der)
        guard let outer = try reader.readTLV(), outer.tag == 0x30 else { return nil }
        var inner = DERReader(bytes: outer.value)
        guard let first = try inner.readTLV() else { return nil }
        if first.tag == 0x02 {
            if first.value == [0] {
                // PKCS#8: version 0, AlgorithmIdentifier SEQUENCE,
                // privateKey OCTET STRING containing SEC1 ECPrivateKey.
                guard let _ = try inner.readTLV(),
                      let octet = try inner.readTLV(),
                      octet.tag == 0x04 else { return nil }
                var nested = DERReader(bytes: octet.value)
                guard let nestedOuter = try nested.readTLV(), nestedOuter.tag == 0x30 else { return nil }
                var sec1 = DERReader(bytes: nestedOuter.value)
                guard let version = try sec1.readTLV(), version.tag == 0x02,
                      let key = try sec1.readTLV(), key.tag == 0x04 else { return nil }
                return key.value
            }
            // SEC1: version INTEGER, privateKey OCTET STRING.
            guard let second = try inner.readTLV(), second.tag == 0x04 else { return nil }
            if second.value.count == 32 { return second.value }
            return nil
        }
        return nil
    }

    struct DERReader {
        let bytes: [UInt8]
        var offset = 0
        init(bytes: [UInt8]) { self.bytes = bytes }

        mutating func readTLV() throws -> (tag: UInt8, value: [UInt8])? {
            guard offset < bytes.count else { return nil }
            let tag = bytes[offset]
            offset += 1
            guard offset < bytes.count else { return nil }
            let first = bytes[offset]
            offset += 1
            var length = 0
            if first & 0x80 == 0 {
                length = Int(first)
            } else {
                let count = Int(first & 0x7F)
                guard count > 0, count <= 4, offset + count <= bytes.count else { return nil }
                for _ in 0..<count {
                    length = (length << 8) | Int(bytes[offset])
                    offset += 1
                }
            }
            guard offset + length <= bytes.count else { return nil }
            let value = Array(bytes[offset..<(offset + length)])
            offset += length
            return (tag, value)
        }
    }
}

public enum GBCredentialsError: Error, CustomStringConvertible {
    case missingResource
    case invalidResource
    case invalidKey
    case signingFailed

    public var description: String {
        switch self {
        case .missingResource: return "缺少内置测试凭据资源"
        case .invalidResource: return "内置测试凭据资源格式非法"
        case .invalidKey: return "测试私钥格式非法"
        case .signingFailed: return "ECDSA 签名失败"
        }
    }
}
