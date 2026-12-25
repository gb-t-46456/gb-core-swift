import Foundation

/// Variable-length encoding used by GB business TLV lengths (section 8.11.1).
///
/// 0xxxxxxx                                    → 0...127
/// 110xxxxx 10xxxxxx                           → 128...2047 (5 + 6 bits)
/// 1110xxxx 10xxxxxx 10xxxxxx                  → 2048...65535 (4 + 6 + 6 bits)
public enum GBVarLength {
    public static func encode(_ length: Int) throws -> Data {
        guard length >= 0, length <= 0xFFFF else {
            throw GBCodecError.invalidValue("TLV length \(length) out of range")
        }
        if length < 0x80 {
            return Data([UInt8(length)])
        }
        if length < 0x800 {
            let high = 0xC0 | UInt8((length >> 6) & 0x1F)
            let low = 0x80 | UInt8(length & 0x3F)
            return Data([high, low])
        }
        let first = 0xE0 | UInt8((length >> 12) & 0x0F)
        let second = 0x80 | UInt8((length >> 6) & 0x3F)
        let third = 0x80 | UInt8(length & 0x3F)
        return Data([first, second, third])
    }

    public static func decode(_ reader: inout ByteReader) throws -> Int {
        let first = try reader.readUInt8()
        if first & 0x80 == 0 {
            return Int(first)
        }
        if first & 0xE0 == 0xC0 {
            let second = try reader.readUInt8()
            guard second & 0xC0 == 0x80 else { throw GBCodecError.invalidTLV("bad 2-byte length") }
            return (Int(first & 0x1F) << 6) | Int(second & 0x3F)
        }
        if first & 0xF0 == 0xE0 {
            let second = try reader.readUInt8()
            let third = try reader.readUInt8()
            guard second & 0xC0 == 0x80, third & 0xC0 == 0x80 else {
                throw GBCodecError.invalidTLV("bad 3-byte length")
            }
            return (Int(first & 0x0F) << 12) | (Int(second & 0x3F) << 6) | Int(third & 0x3F)
        }
        throw GBCodecError.invalidTLV(String(format: "unknown length prefix 0x%02x", first))
    }

    public static func decode(_ data: Data, offset: inout Int) throws -> Int {
        var reader = ByteReader(data, offset: offset)
        let value = try decode(&reader)
        offset = reader.offset
        return value
    }
}

/// A GB business TLV item. `tag` is the 2-byte CID+PID/AID/EID (or a 1-byte
/// nested PID, encoded the same way in the low byte).
public struct GBTLVItem: Equatable, Sendable {
    public var tag: UInt16
    public var value: Data

    public init(tag: UInt16, value: Data) {
        self.tag = tag
        self.value = value
    }

    public static func encode(_ items: [GBTLVItem]) -> Data {
        var out = Data()
        for item in items {
            out.append(UInt8(truncatingIfNeeded: item.tag >> 8))
            out.append(UInt8(truncatingIfNeeded: item.tag))
            if let length = try? GBVarLength.encode(item.value.count) {
                out.append(length)
            }
            out.append(item.value)
        }
        return out
    }

    public static func decode(_ data: Data) throws -> [GBTLVItem] {
        var reader = ByteReader(data)
        var items: [GBTLVItem] = []
        while !reader.isAtEnd {
            let high = try reader.readUInt8()
            let low = try reader.readUInt8()
            let length = try GBVarLength.decode(&reader)
            let value = try reader.readBytes(length)
            items.append(GBTLVItem(tag: UInt16(high) << 8 | UInt16(low), value: value))
        }
        return items
    }

    /// Property/parameter list where each tag is one byte (PID/AID/EID).
    public static func encodeNested(_ items: [(tag: UInt8, value: Data)]) -> Data {
        var out = Data()
        for item in items {
            out.append(item.tag)
            if let length = try? GBVarLength.encode(item.value.count) {
                out.append(length)
            }
            out.append(item.value)
        }
        return out
    }

    public static func decodeNested(_ data: Data) throws -> [(tag: UInt8, value: Data)] {
        var reader = ByteReader(data)
        var items: [(UInt8, Data)] = []
        while !reader.isAtEnd {
            let tag = try reader.readUInt8()
            let length = try GBVarLength.decode(&reader)
            items.append((tag, try reader.readBytes(length)))
        }
        return items
    }
}

/// Classic TLV8 (1-byte tag, 1-byte length) used by provisioning data and
/// option extensions.
public struct TLV8Item: Equatable, Sendable {
    public var tag: UInt8
    public var value: Data

    public init(tag: UInt8, value: Data) {
        self.tag = tag
        self.value = value
    }

    public static func encode(_ items: [TLV8Item]) -> Data {
        var out = Data()
        for item in items {
            precondition(item.value.count <= 255)
            out.append(item.tag)
            out.append(UInt8(item.value.count))
            out.append(item.value)
        }
        return out
    }

    public static func decode(_ data: Data) throws -> [TLV8Item] {
        var reader = ByteReader(data)
        var items: [TLV8Item] = []
        while !reader.isAtEnd {
            let tag = try reader.readUInt8()
            let length = try reader.readUInt8()
            items.append(TLV8Item(tag: tag, value: try reader.readBytes(Int(length))))
        }
        return items
    }
}

/// Generic TLV8 with a caller-supplied tag type (e.g. u16 for transport options).
public enum GenericTLV8 {
    public static func decode(_ data: Data) throws -> [(UInt8, Data)] {
        var reader = ByteReader(data)
        var result: [(UInt8, Data)] = []
        while !reader.isAtEnd {
            let tag = try reader.readUInt8()
            let length = try reader.readUInt8()
            result.append((tag, try reader.readBytes(Int(length))))
        }
        return result
    }
}
