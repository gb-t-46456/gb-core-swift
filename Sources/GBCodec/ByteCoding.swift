import Foundation

/// Little-endian helpers shared by the GB wire codecs.
public extension Data {
    var hexString: String { map { String(format: "%02x", $0) }.joined() }

    init?(hex: String) {
        let cleaned = hex.replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "0x", with: "")
        guard cleaned.count % 2 == 0 else { return nil }
        var bytes: [UInt8] = []
        var index = cleaned.startIndex
        while index < cleaned.endIndex {
            let next = cleaned.index(index, offsetBy: 2)
            guard let byte = UInt8(cleaned[index..<next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        self.init(bytes)
    }

    mutating func appendLE(_ value: UInt16) {
        append(UInt8(truncatingIfNeeded: value))
        append(UInt8(truncatingIfNeeded: value >> 8))
    }

    mutating func appendLE(_ value: UInt32) {
        for shift in stride(from: 0, through: 24, by: 8) {
            append(UInt8(truncatingIfNeeded: value >> UInt32(shift)))
        }
    }

    mutating func appendLE(_ value: Int16) {
        appendLE(UInt16(bitPattern: value))
    }

    mutating func appendLE(_ value: Int32) {
        appendLE(UInt32(bitPattern: value))
    }

    mutating func appendBE(_ value: UInt16) {
        append(UInt8(truncatingIfNeeded: value >> 8))
        append(UInt8(truncatingIfNeeded: value))
    }
}

public struct ByteReader {
    public let data: Data
    public private(set) var offset: Int

    public init(_ data: Data, offset: Int = 0) {
        self.data = data
        self.offset = offset
    }

    public var remaining: Int { data.count - offset }
    public var isAtEnd: Bool { offset >= data.count }

    public mutating func readUInt8() throws -> UInt8 {
        guard remaining >= 1 else { throw GBCodecError.truncated }
        defer { offset += 1 }
        return data[data.startIndex + offset]
    }

    public mutating func readUInt16LE() throws -> UInt16 {
        guard remaining >= 2 else { throw GBCodecError.truncated }
        let b0 = data[data.startIndex + offset]
        let b1 = data[data.startIndex + offset + 1]
        offset += 2
        return UInt16(b0) | (UInt16(b1) << 8)
    }

    public mutating func readUInt16BE() throws -> UInt16 {
        guard remaining >= 2 else { throw GBCodecError.truncated }
        let b0 = data[data.startIndex + offset]
        let b1 = data[data.startIndex + offset + 1]
        offset += 2
        return (UInt16(b0) << 8) | UInt16(b1)
    }

    public mutating func readUInt32LE() throws -> UInt32 {
        guard remaining >= 4 else { throw GBCodecError.truncated }
        var value: UInt32 = 0
        for index in 0..<4 {
            value |= UInt32(data[data.startIndex + offset + index]) << UInt32(index * 8)
        }
        offset += 4
        return value
    }

    public mutating func readBytes(_ count: Int) throws -> Data {
        guard count >= 0, remaining >= count else { throw GBCodecError.truncated }
        let start = data.startIndex + offset
        let slice = data[start..<(start + count)]
        offset += count
        return Data(slice)
    }

    public mutating func readRemaining() -> Data {
        defer { offset = data.count }
        return Data(data[(data.startIndex + offset)...])
    }
}

public struct ByteWriter {
    public private(set) var data = Data()
    public init() {}

    public mutating func write(_ byte: UInt8) { data.append(byte) }
    public mutating func write(_ bytes: Data) { data.append(bytes) }
    public mutating func write(_ bytes: [UInt8]) { data.append(contentsOf: bytes) }
    public mutating func writeLE(_ value: UInt16) { data.appendLE(value) }
    public mutating func writeLE(_ value: UInt32) { data.appendLE(value) }
    public mutating func writeLE(_ value: Int16) { data.appendLE(value) }
    public mutating func writeLE(_ value: Int32) { data.appendLE(value) }
    public mutating func writeBE(_ value: UInt16) { data.appendBE(value) }
}

public enum GBCodecError: Error, Equatable, CustomStringConvertible {
    case truncated
    case invalidTLV(String)
    case invalidValue(String)
    case invalidCBOR(String)
    case unsupportedFormat(String)

    public var description: String {
        switch self {
        case .truncated: return "数据被截断"
        case .invalidTLV(let message): return "TLV 非法：\(message)"
        case .invalidValue(let message): return "值非法：\(message)"
        case .invalidCBOR(let message): return "CBOR 非法：\(message)"
        case .unsupportedFormat(let format): return "不支持的格式：\(format)"
        }
    }
}
