import Foundation
import GBCodec

/// Property access flags, mirroring xiot-core `Access` (Part 4 table 7).
public struct GBAccess: OptionSet, Codable, Hashable, Sendable {
    public let rawValue: Int

    public init(rawValue: Int) {
        self.rawValue = rawValue
    }

    public static let read = GBAccess(rawValue: 1 << 0)
    public static let write = GBAccess(rawValue: 1 << 1)
    public static let notify = GBAccess(rawValue: 1 << 2)
    public static let argument = GBAccess(rawValue: 1 << 3)

    public static let all: GBAccess = [.read, .write, .notify, .argument]

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let names = try container.decode([String].self)
        var access: GBAccess = []
        for name in names {
            switch name.lowercased() {
            case "read", "r": access.insert(.read)
            case "write", "w", "set": access.insert(.write)
            case "notify", "u", "update", "report": access.insert(.notify)
            case "argument", "a": access.insert(.argument)
            default: break
            }
        }
        self = access
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        var names: [String] = []
        if contains(.read) { names.append("read") }
        if contains(.write) { names.append("write") }
        if contains(.notify) { names.append("notify") }
        if contains(.argument) { names.append("argument") }
        try container.encode(names)
    }

    public var part4Names: [String] {
        var names: [String] = []
        if contains(.read) { names.append("R") }
        if contains(.write) { names.append("W") }
        if contains(.notify) { names.append("U") }
        if contains(.argument) { names.append("A") }
        return names
    }
}

/// Value constraint, mirroring xiot-core `ConstraintValue` (value list or
/// value range).
public enum GBPropertyConstraint: Equatable, Sendable {
    case none
    case valueList([GBValue])
    case valueRange(min: Int64, max: Int64, step: Int64)

    /// Validates a property value supplied on the business interface.
    public func validate(_ value: GBValue, format: GBFormat) -> Bool {
        switch self {
        case .none:
            return true
        case .valueList(let allowed):
            if format == .bitmask8 || format == .bitmask16 {
                guard let raw = value.uint64Value else { return false }
                var defined: UInt64 = 0
                for entry in allowed {
                    if let bit = entry.uint64Value, bit < 64 { defined |= (1 << bit) }
                }
                return (raw & ~defined) == 0
            }
            return allowed.contains(value)
        case .valueRange(let min, let max, let step):
            guard let raw = value.int64Value else { return false }
            guard raw >= min, raw <= max else { return false }
            if step > 0 { return (raw - min) % step == 0 }
            return true
        }
    }
}

/// One entry in a property value list. Bitmask entries use `bit` instead of
/// `value`.
public struct GBValueListEntry: Codable, Equatable, Sendable {
    public var value: GBValue?
    public var bit: Int?
    public var description: LocalizedText?

    public init(value: GBValue? = nil, bit: Int? = nil, description: LocalizedText? = nil) {
        self.value = value
        self.bit = bit
        self.description = description
    }

    public var effectiveValue: GBValue? {
        if let value { return value }
        if let bit { return .unsigned(UInt64(bit)) }
        return nil
    }

    enum CodingKeys: String, CodingKey {
        case value, bit, description
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        description = try container.decodeIfPresent(LocalizedText.self, forKey: .description)
        bit = try container.decodeIfPresent(Int.self, forKey: .bit)
        if let boolValue = try? container.decode(Bool.self, forKey: .value) {
            value = .bool(boolValue)
        } else if let uintValue = try? container.decode(UInt64.self, forKey: .value) {
            value = .unsigned(uintValue)
        } else if let intValue = try? container.decode(Int64.self, forKey: .value) {
            value = .signed(intValue)
        } else if let stringValue = try? container.decode(String.self, forKey: .value) {
            value = .string(stringValue)
        } else {
            value = nil
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeIfPresent(description, forKey: .description)
        try container.encodeIfPresent(bit, forKey: .bit)
        try container.encodeIfPresent(value, forKey: .value)
    }
}

extension GBValue: Codable {
    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let boolValue = try? container.decode(Bool.self) {
            self = .bool(boolValue)
        } else if let uintValue = try? container.decode(UInt64.self) {
            self = .unsigned(uintValue)
        } else if let intValue = try? container.decode(Int64.self) {
            self = .signed(intValue)
        } else if let doubleValue = try? container.decode(Double.self) {
            self = .double(doubleValue)
        } else if let stringValue = try? container.decode(String.self) {
            self = .string(stringValue)
        } else if let dataValue = try? container.decode(Data.self) {
            self = .data(dataValue)
        } else if let array = try? container.decode([GBValue].self) {
            self = .array(array)
        } else if let object = try? container.decode([String: GBValue].self) {
            self = .object(object)
        } else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Unsupported GBValue")
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .bool(let value): try container.encode(value)
        case .unsigned(let value): try container.encode(value)
        case .signed(let value): try container.encode(value)
        case .double(let value): try container.encode(value)
        case .string(let value): try container.encode(value)
        case .data(let value): try container.encode(value)
        case .array(let value): try container.encode(value)
        case .object(let value): try container.encode(value)
        }
    }
}
