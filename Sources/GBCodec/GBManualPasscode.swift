import Foundation

/// 11-digit static manual passcode format defined by GB Part 1 Appendix E.1.7.
///
/// The code is `d1...d10` factory random decimal digits plus check digit `d11`.
/// All-same and consecutive increasing/decreasing first-ten-digit sequences are
/// forbidden. The check digit uses alternating weights 2, 1 from right to left
/// (d10 = 2, d9 = 1, ..., d1 = 1), subtracting 9 when `digit * weight > 9`,
/// then `d11 = (10 - (S mod 10)) mod 10`.
public enum GBManualPasscode {
    public static let length = 11
    public static let payloadDigitCount = 10
    public static let checkDigitCount = 1

    /// Returns the E.1.7 check digit for the first 10 digits, or nil if the
    /// input is not ten ASCII digits or uses a forbidden sequence.
    public static func checkDigit(forFirst10 digits: String) -> UInt8? {
        guard isAllowedFirst10(digits) else { return nil }
        return computedCheckDigit(for: digits)
    }

    /// Returns whether `value` is an 11-digit E.1.7 passcode with a valid
    /// check digit and an allowed first-ten-digit sequence.
    public static func isValid(_ value: String) -> Bool {
        let scalars = Array(value.unicodeScalars)
        guard scalars.count == length,
              scalars.allSatisfy({ isDigit($0) }) else {
            return false
        }
        let first10 = String(String.UnicodeScalarView(scalars[0..<payloadDigitCount]))
        guard isAllowedFirst10(first10) else { return false }
        let expected = computedCheckDigit(for: first10)
        return UInt8(scalars[payloadDigitCount].value - 0x30) == expected
    }

    /// Returns whether `digits` is 10 ASCII digits and is neither all the same
    /// nor a consecutive increasing/decreasing sequence.
    public static func isAllowedFirst10(_ digits: String) -> Bool {
        let scalars = Array(digits.unicodeScalars)
        guard scalars.count == payloadDigitCount,
              scalars.allSatisfy({ isDigit($0) }) else {
            return false
        }
        let values = scalars.map { Int($0.value - 0x30) }
        if Set(values).count == 1 { return false }
        var increasing = true
        var decreasing = true
        for index in 0..<(values.count - 1) {
            let delta = values[index + 1] - values[index]
            if delta != 1 { increasing = false }
            if delta != -1 { decreasing = false }
        }
        return !increasing && !decreasing
    }

    /// Optional printed grouping `XXXX-XXX-XXXX` (hyphens do not participate in
    /// validation or PBKDF2).
    public static func formatted(_ value: String) -> String {
        let scalars = Array(value.unicodeScalars)
        guard scalars.count == length, scalars.allSatisfy({ isDigit($0) }) else {
            return value
        }
        return String(String.UnicodeScalarView(scalars[0..<4]))
            + "-" + String(String.UnicodeScalarView(scalars[4..<7]))
            + "-" + String(String.UnicodeScalarView(scalars[7..<11]))
    }

    private static func computedCheckDigit(for digits: String) -> UInt8 {
        let scalars = Array(digits.unicodeScalars)
        var sum = 0
        for index in 0..<scalars.count {
            let digit = Int(scalars[index].value - 0x30)
            // d10 (index 9) has weight 2, d9 weight 1, ..., d1 (index 0) weight 1.
            let weight = (index % 2 == 0) ? 1 : 2
            var value = digit * weight
            if value > 9 { value -= 9 }
            sum += value
        }
        return UInt8((10 - (sum % 10)) % 10)
    }

    private static func isDigit(_ scalar: Unicode.Scalar) -> Bool {
        (0x30...0x39).contains(scalar.value)
    }
}

public extension Data {
    /// True when the bytes are an 11-byte ASCII E.1.7 passcode.
    var isValidManualPasscode: Bool {
        guard let string = String(data: self, encoding: .utf8) else { return false }
        return GBManualPasscode.isValid(string)
    }
}
