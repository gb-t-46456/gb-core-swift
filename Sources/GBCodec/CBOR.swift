import Foundation

/// Minimal deterministic CBOR encoder/decoder for GB object and array
/// property values (Part 4 Appendix C/E).
public enum CBOR {
    public static func encode(_ value: GBValue) throws -> Data {
        var out = Data()
        try append(value, to: &out)
        return out
    }

    private static func append(_ value: GBValue, to out: inout Data) throws {
        switch value {
        case .bool(let bool):
            out.append(bool ? 0xF5 : 0xF4)
        case .unsigned(let integer):
            appendHeader(major: 0, value: integer, to: &out)
        case .signed(let integer):
            if integer >= 0 {
                appendHeader(major: 0, value: UInt64(integer), to: &out)
            } else {
                appendHeader(major: 1, value: UInt64(-1 - integer), to: &out)
            }
        case .double(let double):
            out.append(0xFB)
            let bits = double.bitPattern
            for shift in stride(from: 56, through: 0, by: -8) {
                out.append(UInt8(truncatingIfNeeded: bits >> UInt64(shift)))
            }
        case .string(let string):
            let bytes = Data(string.utf8)
            appendHeader(major: 3, value: UInt64(bytes.count), to: &out)
            out.append(bytes)
        case .data(let data):
            appendHeader(major: 2, value: UInt64(data.count), to: &out)
            out.append(data)
        case .array(let values):
            appendHeader(major: 4, value: UInt64(values.count), to: &out)
            for item in values { try append(item, to: &out) }
        case .object(let map):
            appendHeader(major: 5, value: UInt64(map.count), to: &out)
            // Deterministic map ordering: numeric keys first ascending, then
            // string keys by UTF-8 byte order.
            let keys = map.keys.sorted { lhs, rhs in
                if let l = UInt64(lhs), let r = UInt64(rhs) { return l < r }
                if UInt64(lhs) != nil { return true }
                if UInt64(rhs) != nil { return false }
                return lhs.utf8.lexicographicallyPrecedes(rhs.utf8)
            }
            for key in keys {
                if let numeric = UInt64(key) {
                    try append(.unsigned(numeric), to: &out)
                } else {
                    try append(.string(key), to: &out)
                }
                try append(map[key]!, to: &out)
            }
        }
    }

    private static func appendHeader(major: UInt8, value: UInt64, to out: inout Data) {
        let prefix = major << 5
        if value < 24 {
            out.append(prefix | UInt8(value))
        } else if value <= 0xFF {
            out.append(prefix | 24)
            out.append(UInt8(value))
        } else if value <= 0xFFFF {
            out.append(prefix | 25)
            out.append(UInt8(value >> 8))
            out.append(UInt8(value & 0xFF))
        } else if value <= 0xFFFF_FFFF {
            out.append(prefix | 26)
            for shift in stride(from: 24, through: 0, by: -8) {
                out.append(UInt8((value >> UInt64(shift)) & 0xFF))
            }
        } else {
            out.append(prefix | 27)
            for shift in stride(from: 56, through: 0, by: -8) {
                out.append(UInt8((value >> UInt64(shift)) & 0xFF))
            }
        }
    }
}

public struct CBORDecoder {
    private let bytes: [UInt8]
    private var index = 0

    public init(_ data: Data) {
        bytes = [UInt8](data)
    }

    public mutating func decode() throws -> GBValue {
        let value = try decodeItem()
        guard index == bytes.count else { throw GBCodecError.invalidCBOR("trailing bytes") }
        return value
    }

    private mutating func readByte() throws -> UInt8 {
        guard index < bytes.count else { throw GBCodecError.invalidCBOR("truncated") }
        defer { index += 1 }
        return bytes[index]
    }

    private mutating func readCount(_ additional: UInt8) throws -> UInt64 {
        if additional < 24 { return UInt64(additional) }
        let length: Int
        switch additional {
        case 24: length = 1
        case 25: length = 2
        case 26: length = 4
        case 27: length = 8
        default: throw GBCodecError.invalidCBOR("bad additional info")
        }
        var value: UInt64 = 0
        for _ in 0..<length { value = (value << 8) | UInt64(try readByte()) }
        return value
    }

    private mutating func readUInt64BE(_ count: Int) throws -> UInt64 {
        var value: UInt64 = 0
        for _ in 0..<count { value = (value << 8) | UInt64(try readByte()) }
        return value
    }

    private mutating func decodeItem() throws -> GBValue {
        let initial = try readByte()
        let major = initial >> 5
        let additional = initial & 0x1F

        switch major {
        case 0:
            return .unsigned(try readCount(additional))
        case 1:
            let n = try readCount(additional)
            return .signed(Int64(bitPattern: ~n))
        case 2:
            let count = Int(try readCount(additional))
            guard index + count <= bytes.count else { throw GBCodecError.invalidCBOR("truncated bytes") }
            let data = Data(bytes[index..<(index + count)])
            index += count
            return .data(data)
        case 3:
            let count = Int(try readCount(additional))
            guard index + count <= bytes.count else { throw GBCodecError.invalidCBOR("truncated string") }
            let text = String(bytes: bytes[index..<(index + count)], encoding: .utf8) ?? ""
            index += count
            return .string(text)
        case 4:
            let count = Int(try readCount(additional))
            var values: [GBValue] = []
            for _ in 0..<count { values.append(try decodeItem()) }
            return .array(values)
        case 5:
            let count = Int(try readCount(additional))
            var map: [String: GBValue] = [:]
            for _ in 0..<count {
                let keyValue = try decodeItem()
                let key: String
                switch keyValue {
                case .string(let s): key = s
                case .unsigned(let u): key = String(u)
                case .signed(let s): key = String(s)
                default: throw GBCodecError.invalidCBOR("unsupported map key")
                }
                map[key] = try decodeItem()
            }
            return .object(map)
        case 7:
            switch additional {
            case 20: return .bool(false)
            case 21: return .bool(true)
            case 22, 23: return .bool(false)
            case 26:
                let bits = UInt32(try readUInt64BE(4))
                return .double(Double(Float(bitPattern: bits)))
            case 27:
                let bits = try readUInt64BE(8)
                return .double(Double(bitPattern: bits))
            default:
                throw GBCodecError.invalidCBOR("unsupported simple value \(additional)")
            }
        default:
            throw GBCodecError.invalidCBOR("unsupported major type \(major)")
        }
    }
}
