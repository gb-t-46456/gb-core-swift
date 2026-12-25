import Foundation

/// A point on the NIST P-256 curve in Jacobian coordinates.
///
/// `z == 0` encodes the point at infinity. Arithmetic is not constant-time;
/// this is a simulator, not a hardened key store.
public struct P256Point: Sendable, Equatable {
    public var x: UInt256
    public var y: UInt256
    public var z: UInt256

    public init(x: UInt256, y: UInt256, z: UInt256 = .one) {
        self.x = x
        self.y = y
        self.z = z
    }

    public static let infinity = P256Point(x: .one, y: .one, z: .zero)

    public var isInfinity: Bool { z.isZero }
}

/// Minimal P-256 implementation: field/point arithmetic, point compression and
/// ECDH. Only what GB PAKE and session establishment need.
public enum P256 {

    // MARK: Constants

    public static let field = PrimeModulus(UInt256(hex: "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"))
    public static let order = PrimeModulus(UInt256(hex: "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"))

    static let b = UInt256(hex: "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B")

    public static let generator = P256Point(
        x: UInt256(hex: "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296"),
        y: UInt256(hex: "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5")
    )

    /// SPAKE2+ M point (chip `kSpake2p_M`).
    public static let spakeM = P256Point(
        x: UInt256(hex: "886E2F97ACE46E55BA9DD7242579F2993B64E16EF3DCAB95AFD497333D8FA12F"),
        y: UInt256(hex: "5FF355163E43CE224E0B0E65FF02AC8E5C7BE09419C785E0CA547D55A12E2D20")
    )

    /// SPAKE2+ N point (chip `kSpake2p_N`).
    public static let spakeN = P256Point(
        x: UInt256(hex: "D8BBD6C639C62937B04D997F38C3770719C629D7014D49A24B4F98BAA1292B49"),
        y: UInt256(hex: "07D60AA6BFADE45008A636337F5168C64D9BD36034808CD564490B1E656EDBE7")
    )

    // MARK: Field helpers

    static func fmul(_ a: UInt256, _ b: UInt256) -> UInt256 { field.mul(a, b) }
    static func fadd(_ a: UInt256, _ b: UInt256) -> UInt256 { field.add(a, b) }
    static func fsub(_ a: UInt256, _ b: UInt256) -> UInt256 { field.sub(a, b) }
    static func fsqr(_ a: UInt256) -> UInt256 { field.mul(a, a) }

    // MARK: Group law

    public static func negate(_ point: P256Point) -> P256Point {
        P256Point(x: point.x, y: field.negate(point.y), z: point.z)
    }

    public static func double(_ point: P256Point) -> P256Point {
        guard !point.isInfinity, !point.y.isZero else { return .infinity }
        // a = -3 optimized doubling (dbl-2001-b).
        let xx = fsqr(point.x)
        let yy = fsqr(point.y)
        let yyyy = fsqr(yy)
        let zz = fsqr(point.z)
        let s = fmul(UInt256(2), fsub(fsub(fsqr(fadd(point.x, yy)), xx), yyyy))
        let m = fmul(UInt256(3), fsub(xx, fsqr(zz)))
        let t = fsub(fsqr(m), fmul(UInt256(2), s))

        var result = P256Point(x: .zero, y: .zero, z: .zero)
        result.x = t
        result.y = fsub(fmul(m, fsub(s, t)), fmul(UInt256(8), yyyy))
        result.z = fsub(fsub(fsqr(fadd(point.y, point.z)), yy), zz)
        return result
    }

    public static func add(_ lhs: P256Point, _ rhs: P256Point) -> P256Point {
        if lhs.isInfinity { return rhs }
        if rhs.isInfinity { return lhs }

        let z1z1 = fsqr(lhs.z)
        let z2z2 = fsqr(rhs.z)
        let u1 = fmul(lhs.x, z2z2)
        let u2 = fmul(rhs.x, z1z1)
        let s1 = fmul(fmul(lhs.y, rhs.z), z2z2)
        let s2 = fmul(fmul(rhs.y, lhs.z), z1z1)

        let h = fsub(u2, u1)
        let r = fsub(s2, s1)
        if h.isZero {
            if r.isZero { return double(lhs) }
            return .infinity
        }

        let hh = fsqr(h)
        let hhh = fmul(h, hh)
        let v = fmul(u1, hh)

        var result = P256Point(x: .zero, y: .zero, z: .zero)
        result.x = fsub(fsub(fsqr(r), hhh), fmul(UInt256(2), v))
        result.y = fsub(fmul(r, fsub(v, result.x)), fmul(s1, hhh))
        result.z = fmul(fmul(lhs.z, rhs.z), h)
        return result
    }

    public static func subtract(_ lhs: P256Point, _ rhs: P256Point) -> P256Point {
        add(lhs, negate(rhs))
    }

    /// Scalar multiplication (double-and-add, MSB first).
    public static func multiply(_ point: P256Point, _ scalar: UInt256) -> P256Point {
        var result = P256Point.infinity
        var addend = point
        for bit in 0..<256 {
            if scalar.bit(bit) {
                result = add(result, addend)
            }
            addend = double(addend)
        }
        return result
    }

    /// Reduces a scalar modulo the group order.
    public static func reduceScalar(_ value: UInt256) -> UInt256 {
        order.reduceOnce(value)
    }

    // MARK: Encoding

    /// Uncompressed encoding: `0x04 || X || Y` (65 bytes), as used by GB PAKE.
    public static func encodeUncompressed(_ point: P256Point) -> Data {
        precondition(!point.isInfinity)
        let zInv = field.inverse(point.z)
        let zInv2 = fsqr(zInv)
        let x = fmul(point.x, zInv2)
        let y = fmul(point.y, fmul(zInv2, zInv))
        var data = Data([0x04])
        data.append(contentsOf: x.bigEndianBytes)
        data.append(contentsOf: y.bigEndianBytes)
        return data
    }

    /// SEC1 compressed encoding: `0x02/0x03 || X` (33 bytes).
    public static func encodeCompressed(_ point: P256Point) -> Data {
        precondition(!point.isInfinity)
        let zInv = field.inverse(point.z)
        let x = fmul(point.x, fsqr(zInv))
        let y = fmul(point.y, fmul(fsqr(zInv), zInv))
        var data = Data([y.isOdd ? 0x03 : 0x02])
        data.append(contentsOf: x.bigEndianBytes)
        return data
    }

    public static func decode(_ data: Data) throws -> P256Point {
        let bytes = [UInt8](data)
        guard let prefix = bytes.first else {
            throw P256Error.invalidPoint("empty point encoding")
        }
        switch prefix {
        case 0x04:
            guard bytes.count == 65 else {
                throw P256Error.invalidPoint("uncompressed point must be 65 bytes")
            }
            let x = UInt256(bigEndian: Array(bytes[1..<33]))
            let y = UInt256(bigEndian: Array(bytes[33..<65]))
            let point = P256Point(x: x, y: y)
            guard isValidAffine(point) else {
                throw P256Error.invalidPoint("point is not on the curve")
            }
            return point
        case 0x02, 0x03:
            guard bytes.count == 33 else {
                throw P256Error.invalidPoint("compressed point must be 33 bytes")
            }
            let x = UInt256(bigEndian: Array(bytes[1..<33]))
            guard x < field.modulus else {
                throw P256Error.invalidPoint("x is not a field element")
            }
            let rhs = fadd(fsub(fsub(fsub(fmul(x, fsqr(x)), x), x), x), b) // x^3 - 3x + b
            // p ≡ 3 (mod 4), so sqrt = rhs^((p+1)/4).
            let y = field.power(rhs, Self.sqrtExponent)
            guard fsqr(y) == rhs else {
                throw P256Error.invalidPoint("x has no square root on the curve")
            }
            // The prefix selects the root with matching parity.
            let wantOdd = prefix == 0x03
            let flipped = y.isOdd != wantOdd
            return P256Point(x: x, y: flipped ? field.negate(y) : y)
        default:
            throw P256Error.invalidPoint("unknown point prefix 0x\(String(format: "%02X", prefix))")
        }
    }

    /// `(p + 1) / 4` for P-256.
    static let sqrtExponent: UInt256 = {
        field.modulus.adding(.one).sum.shiftedRightOne().shiftedRightOne()
    }()

    public static func isValidAffine(_ point: P256Point) -> Bool {
        guard point.x < field.modulus, point.y < field.modulus else { return false }
        let left = fsqr(point.y)
        let x3 = fmul(point.x, fsqr(point.x))
        let right = fadd(fsub(fsub(fsub(x3, point.x), point.x), point.x), b)
        return left == right
    }

    // MARK: ECDH

    /// Returns the 32-byte big-endian X coordinate of `scalar * point`.
    public static func sharedSecret(privateScalar: UInt256, publicPoint: P256Point) -> Data {
        let shared = multiply(publicPoint, privateScalar)
        guard !shared.isInfinity else { return Data(repeating: 0, count: 32) }
        let zInv = field.inverse(shared.z)
        return Data(fmul(shared.x, fsqr(zInv)).bigEndianBytes)
    }

    public static func publicKey(for scalar: UInt256) -> P256Point {
        multiply(generator, scalar)
    }
}

public enum P256Error: Error, Equatable, CustomStringConvertible {
    case invalidPoint(String)

    public var description: String {
        switch self {
        case let .invalidPoint(reason): return "无效的 P-256 点：\(reason)"
        }
    }
}
