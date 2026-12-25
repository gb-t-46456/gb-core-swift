import Foundation

/// A property/parameter value, independent of its GB wire format.
public enum GBValue: Equatable, Sendable {
    case bool(Bool)
    case unsigned(UInt64)
    case signed(Int64)
    case double(Double)
    case string(String)
    case data(Data)
    case array([GBValue])
    case object([String: GBValue])

    public var displayText: String {
        switch self {
        case .bool(let value): return value ? "true" : "false"
        case .unsigned(let value): return String(value)
        case .signed(let value): return String(value)
        case .double(let value):
            return value.rounded() == value ? String(Int64(value)) : String(format: "%g", value)
        case .string(let value): return value
        case .data(let value): return value.hexString
        case .array(let values): return "[" + values.map(\.displayText).joined(separator: ", ") + "]"
        case .object(let values):
            return "{" + values.keys.sorted().map { "\($0): \(values[$0]!.displayText)" }.joined(separator: ", ") + "}"
        }
    }

    public var boolValue: Bool? {
        if case .bool(let value) = self { return value }
        return nil
    }

    public var int64Value: Int64? {
        switch self {
        case .unsigned(let value): return value <= UInt64(Int64.max) ? Int64(value) : nil
        case .signed(let value): return value
        case .double(let value): return value.rounded() == value ? Int64(value) : nil
        case .bool(let value): return value ? 1 : 0
        default: return nil
        }
    }

    public var uint64Value: UInt64? {
        switch self {
        case .unsigned(let value): return value
        case .signed(let value): return value >= 0 ? UInt64(value) : nil
        case .double(let value): return value >= 0 && value.rounded() == value ? UInt64(value) : nil
        case .bool(let value): return value ? 1 : 0
        default: return nil
        }
    }

    public var doubleValue: Double? {
        switch self {
        case .unsigned(let value): return Double(value)
        case .signed(let value): return Double(value)
        case .double(let value): return value
        default: return nil
        }
    }

    public var stringValue: String? {
        if case .string(let value) = self { return value }
        return nil
    }
}

/// GB value formats (Part 4 table 5).
public enum GBFormat: String, CaseIterable, Sendable {
    case bool
    case uint8
    case uint16
    case uint32
    case int8
    case int16
    case int32
    case scaled16
    case scaled32
    case string
    case bitmask8
    case bitmask16
    case uint8Array = "uint8[]"

    public static func parse(_ raw: String) -> GBFormat? {
        if let direct = GBFormat(rawValue: raw) { return direct }
        return raw == "uint8[]" ? .uint8Array : nil
    }

    /// Fixed wire size for simple values, or nil for variable/scaled values.
    public var fixedLength: Int? {
        switch self {
        case .bool, .uint8, .int8, .bitmask8: return 1
        case .uint16, .int16, .scaled16, .bitmask16: return 2
        case .uint32, .int32, .scaled32: return 4
        case .string, .uint8Array: return nil
        }
    }
}

/// Zig-zag free big-endian-free binary value codec matching Part 4.
/// All multi-byte integers are little-endian. `scaled16`/`scaled32` values on
/// the wire are `scale:int8 || raw:int16/int32`, where `scale` is the number of
/// decimal places (0.1 → 1); the caller supplies it as the declaration's scale.
public enum GBValueCodec {
    public static func encode(_ value: GBValue, format: GBFormat, scaleByte: Int = 0) throws -> Data {
        var out = ByteWriter()
        switch format {
        case .bool:
            let boolResult: Bool
            if let explicit = value.boolValue {
                boolResult = explicit
            } else {
                boolResult = (value.uint64Value ?? 0) != 0
            }
            out.write(boolResult ? 1 : 0)
        case .uint8, .bitmask8:
            guard let v = value.uint64Value, v <= UInt8.max else { throw GBCodecError.invalidValue("uint8") }
            out.write(UInt8(v))
        case .uint16, .bitmask16:
            guard let v = value.uint64Value, v <= UInt16.max else { throw GBCodecError.invalidValue("uint16") }
            out.writeLE(UInt16(v))
        case .uint32:
            guard let v = value.uint64Value, v <= UInt32.max else { throw GBCodecError.invalidValue("uint32") }
            out.writeLE(UInt32(v))
        case .int8:
            guard let v = value.int64Value, v >= Int8.min, v <= Int8.max else { throw GBCodecError.invalidValue("int8") }
            out.write(UInt8(bitPattern: Int8(v)))
        case .int16:
            guard let v = value.int64Value, v >= Int16.min, v <= Int16.max else { throw GBCodecError.invalidValue("int16") }
            out.writeLE(Int16(v))
        case .int32:
            guard let v = value.int64Value, v >= Int32.min, v <= Int32.max else { throw GBCodecError.invalidValue("int32") }
            out.writeLE(Int32(v))
        case .scaled16:
            guard let v = value.int64Value, v >= Int16.min, v <= Int16.max else { throw GBCodecError.invalidValue("scaled16") }
            out.write(UInt8(bitPattern: Int8(scaleByte)))
            out.writeLE(Int16(v))
        case .scaled32:
            guard let v = value.int64Value, v >= Int32.min, v <= Int32.max else { throw GBCodecError.invalidValue("scaled32") }
            out.write(UInt8(bitPattern: Int8(scaleByte)))
            out.writeLE(Int32(v))
        case .string:
            guard let text = value.stringValue else { throw GBCodecError.invalidValue("string") }
            out.write(Data(text.utf8))
        case .uint8Array:
            switch value {
            case .data(let data): out.write(data)
            case .array(let values):
                for item in values {
                    guard let v = item.uint64Value, v <= UInt8.max else { throw GBCodecError.invalidValue("uint8[]") }
                    out.write(UInt8(v))
                }
            default: throw GBCodecError.invalidValue("uint8[]")
            }
        }
        return out.data
    }

    public static func decode(_ data: Data, format: GBFormat) throws -> GBValue {
        var reader = ByteReader(data)
        return try decode(&reader, format: format, length: data.count)
    }

    public static func decode(_ reader: inout ByteReader, format: GBFormat, length: Int) throws -> GBValue {
        guard reader.remaining >= length else { throw GBCodecError.truncated }
        switch format {
        case .bool:
            let b = try reader.readUInt8()
            return .bool(b != 0)
        case .uint8, .bitmask8:
            return .unsigned(UInt64(try reader.readUInt8()))
        case .uint16, .bitmask16:
            return .unsigned(UInt64(try reader.readUInt16LE()))
        case .uint32:
            return .unsigned(UInt64(try reader.readUInt32LE()))
        case .int8:
            return .signed(Int64(Int8(bitPattern: try reader.readUInt8())))
        case .int16:
            return .signed(Int64(Int16(bitPattern: try reader.readUInt16LE())))
        case .int32:
            return .signed(Int64(Int32(bitPattern: try reader.readUInt32LE())))
        case .scaled16:
            guard length == 3 else { throw GBCodecError.invalidValue("scaled16 length \(length)") }
            _ = try reader.readUInt8() // scale byte
            return .signed(Int64(Int16(bitPattern: try reader.readUInt16LE())))
        case .scaled32:
            guard length == 5 else { throw GBCodecError.invalidValue("scaled32 length \(length)") }
            _ = try reader.readUInt8()
            return .signed(Int64(Int32(bitPattern: try reader.readUInt32LE())))
        case .string:
            let bytes = try reader.readBytes(length)
            return .string(String(data: bytes, encoding: .utf8) ?? "")
        case .uint8Array:
            return .data(try reader.readBytes(length))
        }
    }

    /// Models object/array values as CBOR per Part 4 Appendix E.
    public static func encodeObjectOrArray(_ value: GBValue) throws -> Data {
        try CBOR.encode(value)
    }

    public static func decodeObjectOrArray(_ data: Data) throws -> GBValue {
        var decoder = CBORDecoder(data)
        return try decoder.decode()
    }
}
