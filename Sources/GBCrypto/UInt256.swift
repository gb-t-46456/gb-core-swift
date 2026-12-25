import Foundation

/// Unsigned 256-bit integer stored as four 64-bit limbs, little-endian.
///
/// Deliberately minimal: only what the P-256 / SPAKE2+ implementation needs.
public struct UInt256: Sendable, Hashable, Comparable, CustomStringConvertible {
    public var l0: UInt64
    public var l1: UInt64
    public var l2: UInt64
    public var l3: UInt64

    public init(l0: UInt64, l1: UInt64, l2: UInt64, l3: UInt64) {
        self.l0 = l0
        self.l1 = l1
        self.l2 = l2
        self.l3 = l3
    }

    public init(_ value: UInt64) {
        self.init(l0: value, l1: 0, l2: 0, l3: 0)
    }

    public static let zero = UInt256(0)
    public static let one = UInt256(1)

    public func limb(_ index: Int) -> UInt64 {
        switch index {
        case 0: return l0
        case 1: return l1
        case 2: return l2
        default: return l3
        }
    }

    /// Big-endian 32-byte representation (the encoding used by P-256 points).
    public init(bigEndian bytes: [UInt8]) {
        precondition(bytes.count <= 32, "value does not fit in 256 bits")
        var padded = [UInt8](repeating: 0, count: 32)
        padded.replaceSubrange((32 - bytes.count)..<32, with: bytes)
        self.init(
            l0: Self.word(padded, 24),
            l1: Self.word(padded, 16),
            l2: Self.word(padded, 8),
            l3: Self.word(padded, 0)
        )
    }

    public init(bigEndian data: Data) {
        self.init(bigEndian: [UInt8](data))
    }

    /// Parses a hex string with optional `0x` prefix. Shorter strings are
    /// left-padded with zeros.
    public init(hex: String) {
        var text = hex
        if text.hasPrefix("0x") || text.hasPrefix("0X") {
            text.removeFirst(2)
        }
        precondition(text.count <= 64, "hex value exceeds 256 bits")
        if text.count < 64 {
            text = String(repeating: "0", count: 64 - text.count) + text
        }
        let chars = Array(text)
        func word(_ index: Int) -> UInt64 {
            let start = index * 16
            var value: UInt64 = 0
            for offset in 0..<16 {
                guard let digit = chars[start + offset].hexDigitValue else {
                    preconditionFailure("invalid hex digit")
                }
                value = (value << 4) | UInt64(digit)
            }
            return value
        }
        self.init(l0: word(3), l1: word(2), l2: word(1), l3: word(0))
    }

    private static func word(_ bytes: [UInt8], _ offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for index in offset..<(offset + 8) {
            value = (value << 8) | UInt64(bytes[index])
        }
        return value
    }

    public var bigEndianBytes: [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 32)
        for (wordIndex, limb) in [l3, l2, l1, l0].enumerated() {
            for byteIndex in 0..<8 {
                bytes[wordIndex * 8 + byteIndex] =
                    UInt8(truncatingIfNeeded: limb >> UInt64((7 - byteIndex) * 8))
            }
        }
        return bytes
    }

    public var description: String {
        bigEndianBytes.map { String(format: "%02X", $0) }.joined()
    }

    public var isZero: Bool {
        l0 == 0 && l1 == 0 && l2 == 0 && l3 == 0
    }

    public var isOdd: Bool { l0 & 1 == 1 }

    public func bit(_ index: Int) -> Bool {
        precondition((0..<256).contains(index))
        return (limb(index / 64) >> UInt64(index % 64)) & 1 == 1
    }

    public static func < (lhs: UInt256, rhs: UInt256) -> Bool {
        if lhs.l3 != rhs.l3 { return lhs.l3 < rhs.l3 }
        if lhs.l2 != rhs.l2 { return lhs.l2 < rhs.l2 }
        if lhs.l1 != rhs.l1 { return lhs.l1 < rhs.l1 }
        return lhs.l0 < rhs.l0
    }

    public func adding(_ other: UInt256) -> (sum: UInt256, overflow: Bool) {
        var result = UInt256.zero
        var carry: UInt64 = 0
        for index in 0..<4 {
            let (partial, overflow1) = limb(index).addingReportingOverflow(other.limb(index))
            let (total, overflow2) = partial.addingReportingOverflow(carry)
            result.setLimb(index, total)
            carry = (overflow1 ? 1 : 0) &+ (overflow2 ? 1 : 0)
        }
        return (result, carry != 0)
    }

    public func subtracting(_ other: UInt256) -> (difference: UInt256, borrow: Bool) {
        var result = UInt256.zero
        var borrow: UInt64 = 0
        for index in 0..<4 {
            let (partial, borrow1) = limb(index).subtractingReportingOverflow(other.limb(index))
            let (total, borrow2) = partial.subtractingReportingOverflow(borrow)
            result.setLimb(index, total)
            borrow = (borrow1 ? 1 : 0) &+ (borrow2 ? 1 : 0)
        }
        return (result, borrow != 0)
    }

    /// Logical right shift by one bit.
    public func shiftedRightOne() -> UInt256 {
        var result = UInt256.zero
        var carry: UInt64 = 0
        for index in (0..<4).reversed() {
            let limb = self.limb(index)
            result.setLimb(index, (limb >> 1) | (carry << 63))
            carry = limb & 1
        }
        return result
    }

    mutating func setLimb(_ index: Int, _ value: UInt64) {
        switch index {
        case 0: l0 = value
        case 1: l1 = value
        case 2: l2 = value
        default: l3 = value
        }
    }

    /// Little-endian 32-bit words (8 of them); the Montgomery code works on
    /// 32-bit limbs so every intermediate product fits in a `UInt64`.
    static func words32(_ value: UInt256) -> [UInt32] {
        var words = [UInt32](repeating: 0, count: 8)
        for index in 0..<4 {
            let limb = value.limb(index)
            words[index * 2] = UInt32(truncatingIfNeeded: limb)
            words[index * 2 + 1] = UInt32(truncatingIfNeeded: limb >> 32)
        }
        return words
    }

    static func from32(_ words: [UInt32], offset: Int = 0) -> UInt256 {
        func combine(_ low: UInt32, _ high: UInt32) -> UInt64 {
            UInt64(low) | (UInt64(high) << 32)
        }
        return UInt256(
            l0: combine(words[offset], words[offset + 1]),
            l1: combine(words[offset + 2], words[offset + 3]),
            l2: combine(words[offset + 4], words[offset + 5]),
            l3: combine(words[offset + 6], words[offset + 7])
        )
    }
}

// MARK: - Montgomery arithmetic

/// Modular arithmetic modulo an odd 256-bit prime, using Montgomery
/// multiplication. Values stay in the ordinary (non-Montgomery)
/// representation; conversion happens inside `mul`/`power`.
///
/// Implemented with 32-bit limbs: a 32x32 product plus two 32-bit addends
/// always fits in a `UInt64`, which keeps carries exact and portable.
public struct PrimeModulus: Sendable {
    public let modulus: UInt256
    /// `-modulus^-1 mod 2^32` (32-bit, matching the working limb size).
    let n0inv: UInt32
    /// `R^2 mod modulus`, R = 2^256.
    let r2: UInt256

    public init(_ modulus: UInt256) {
        precondition(!modulus.isZero && modulus.isOdd, "modulus must be odd")
        self.modulus = modulus

        // Newton iteration: inverse of the low word modulo 2^32.
        let m0 = UInt32(truncatingIfNeeded: modulus.l0)
        var inverse: UInt32 = 1
        for _ in 0..<5 {
            inverse = inverse &* (2 &- m0 &* inverse)
        }
        self.n0inv = 0 &- inverse

        // R^2 mod m by 512 modular doublings.
        var value = UInt256.one
        for _ in 0..<512 {
            value = Self.doubleMod(value, modulus)
        }
        self.r2 = value
    }

    private static func doubleMod(_ value: UInt256, _ modulus: UInt256) -> UInt256 {
        let (sum, overflow) = value.adding(value)
        if overflow || sum >= modulus {
            return sum.subtracting(modulus).difference
        }
        return sum
    }

    /// `a * b * R^-1 mod m`.
    public func montgomeryMultiply(_ a: UInt256, _ b: UInt256) -> UInt256 {
        let pa = UInt256.words32(a)
        let pb = UInt256.words32(b)
        let m = UInt256.words32(modulus)

        // Full 512-bit product (16 limbs) plus two carry limbs.
        var t = [UInt32](repeating: 0, count: 18)
        for i in 0..<8 {
            var carry: UInt64 = 0
            let bi = UInt64(pb[i])
            for j in 0..<8 {
                let sum = bi &* UInt64(pa[j]) &+ UInt64(t[i + j]) &+ carry
                t[i + j] = UInt32(truncatingIfNeeded: sum)
                carry = sum >> 32
            }
            t[i + 8] = UInt32(truncatingIfNeeded: UInt64(t[i + 8]) &+ carry)
        }

        // Montgomery reduction: 8 rounds of `t += q * m << 32*i`.
        for i in 0..<8 {
            let q = UInt64(t[i]) &* UInt64(n0inv) & 0xFFFF_FFFF
            var carry: UInt64 = 0
            for j in 0..<8 {
                let sum = q &* UInt64(m[j]) &+ UInt64(t[i + j]) &+ carry
                t[i + j] = UInt32(truncatingIfNeeded: sum)
                carry = sum >> 32
            }
            var index = i + 8
            var extra = carry
            while extra != 0 && index < t.count {
                let sum = UInt64(t[index]) &+ extra
                t[index] = UInt32(truncatingIfNeeded: sum)
                extra = sum >> 32
                index += 1
            }
        }

        var result = UInt256.from32(t, offset: 8)
        let highWord = t[16]
        if highWord != 0 || result >= modulus {
            result = result.subtracting(modulus).difference
        }
        return result
    }

    /// Converts into Montgomery form (`a * R mod m`).
    public func toMontgomery(_ a: UInt256) -> UInt256 {
        montgomeryMultiply(a, r2)
    }

    /// Converts out of Montgomery form (`a * R^-1 mod m`).
    public func fromMontgomery(_ a: UInt256) -> UInt256 {
        montgomeryMultiply(a, UInt256.one)
    }

    public func mul(_ a: UInt256, _ b: UInt256) -> UInt256 {
        // Montgomery form of one operand turns the R^-1 factor into a*b.
        montgomeryMultiply(toMontgomery(reduceOnce(a)), reduceOnce(b))
    }

    public func add(_ a: UInt256, _ b: UInt256) -> UInt256 {
        let (sum, overflow) = a.adding(b)
        if overflow || sum >= modulus {
            return sum.subtracting(modulus).difference
        }
        return sum
    }

    public func sub(_ a: UInt256, _ b: UInt256) -> UInt256 {
        let (difference, borrow) = a.subtracting(b)
        return borrow ? difference.adding(modulus).sum : difference
    }

    public func negate(_ a: UInt256) -> UInt256 {
        a.isZero ? a : modulus.subtracting(a).difference
    }

    /// `base^exponent mod m` (square-and-multiply, Montgomery form).
    public func power(_ base: UInt256, _ exponent: UInt256) -> UInt256 {
        var result = toMontgomery(reduceOnce(.one))
        let baseMont = toMontgomery(reduceOnce(base))
        for bit in stride(from: 255, through: 0, by: -1) {
            result = montgomeryMultiply(result, result)
            if exponent.bit(bit) {
                result = montgomeryMultiply(result, baseMont)
            }
        }
        return fromMontgomery(result)
    }

    /// Multiplicative inverse via Fermat's little theorem.
    public func inverse(_ a: UInt256) -> UInt256 {
        precondition(!a.isZero, "cannot invert zero")
        return power(a, modulus.subtracting(UInt256(2)).difference)
    }

    /// Reduces a value that may exceed the modulus by one conditional subtraction.
    public func reduceOnce(_ a: UInt256) -> UInt256 {
        a >= modulus ? a.subtracting(modulus).difference : a
    }
}
