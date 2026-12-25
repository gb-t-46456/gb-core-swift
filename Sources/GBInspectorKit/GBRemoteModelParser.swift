import Foundation
import GBDeviceCoreKit

/// Decoded local thing model (Part 4 Appendix C key dictionary) retrieved from
/// a device via LocalModelRequest. This mirrors the CBOR model served by the
/// device simulator but uses stable Swift structs for the inspector UI.
public struct GBRemoteModel: Equatable, Sendable {
    public var modelID: Data
    public var description: String
    public var services: [GBRemoteService]

    public var modelIDHex: String { modelID.hexString }

    public func service(iid: Int) -> GBRemoteService? {
        services.first { $0.iid == iid }
    }

    public func property(tag: UInt16) -> GBRemoteProperty? {
        service(iid: Int(tag >> 8))?.property(pid: Int(tag & 0xFF))
    }

    public func action(cid: Int, aid: Int) -> GBRemoteAction? {
        service(iid: cid)?.action(iid: aid)
    }

    public func event(cid: Int, eid: Int) -> GBRemoteEvent? {
        service(iid: cid)?.event(iid: eid)
    }

    public var allProperties: [GBRemoteProperty] {
        services.flatMap(\.properties)
    }
}

public struct GBRemoteService: Equatable, Sendable, Identifiable {
    public var iid: Int
    public var typeCode: Int
    public var name: String
    public var description: String
    public var properties: [GBRemoteProperty]
    public var actions: [GBRemoteAction]
    public var events: [GBRemoteEvent]

    public var id: Int { iid }

    public func property(pid: Int) -> GBRemoteProperty? {
        properties.first { $0.iid == pid }
    }

    public func action(iid: Int) -> GBRemoteAction? {
        actions.first { $0.iid == iid }
    }

    public func event(iid: Int) -> GBRemoteEvent? {
        events.first { $0.iid == iid }
    }
}

public struct GBRemoteValueListEntry: Equatable, Sendable, Identifiable {
    public var value: GBValue?
    public var bit: Int?
    public var description: String

    public var id: String { "\(String(describing: value))-\(bit ?? -1)-\(description)" }
    public var displayValue: String {
        if let bit { return "bit \(bit)" }
        return value?.displayText ?? ""
    }
}

public struct GBRemoteValueRange: Equatable, Sendable {
    public var min: Int64
    public var max: Int64
    public var step: Int64
    public var scaleDecimals: Int?
}

public struct GBRemoteProperty: Equatable, Sendable, Identifiable {
    public var cid: Int
    public var iid: Int
    public var typeCode: Int
    public var name: String
    public var description: String
    public var formatText: String
    public var access: [String]
    public var valueList: [GBRemoteValueListEntry]
    public var valueRange: GBRemoteValueRange?
    public var maxLength: Int?
    public var unit: String?

    public var id: UInt16 { tag }
    public var tag: UInt16 { UInt16(cid) << 8 | UInt16(iid) }
    public var parsedFormat: GBFormat { GBFormat.parse(formatText) ?? .string }
    public var scaleDecimals: Int { valueRange?.scaleDecimals ?? 0 }
    public var scaleCoefficient: Double {
        guard scaleDecimals > 0 else { return 1 }
        return 1.0 / pow(10.0, Double(scaleDecimals))
    }

    public var accessFlags: GBAccess {
        var flags: GBAccess = []
        for item in access {
            switch item.uppercased() {
            case "R", "READ": flags.insert(.read)
            case "W", "WRITE": flags.insert(.write)
            case "U", "NOTIFY": flags.insert(.notify)
            case "A", "ARGUMENT": flags.insert(.argument)
            default: break
            }
        }
        return flags
    }

    public var isReadable: Bool { accessFlags.contains(.read) }
    public var isWritable: Bool { accessFlags.contains(.write) }
    public var isNotifiable: Bool { accessFlags.contains(.notify) }
    public var accessText: String { access.isEmpty ? "-" : access.joined(separator: "") }

    public func encode(_ value: GBValue) throws -> Data {
        try GBValueCodec.encode(value, format: parsedFormat, scaleByte: scaleDecimals)
    }

    public func decode(_ data: Data) throws -> GBValue {
        try GBValueCodec.decode(data, format: parsedFormat)
    }

    /// Human display text applying the scale coefficient for scaled formats.
    public func displayText(for value: GBValue) -> String {
        let isScaled = parsedFormat == .scaled16 || parsedFormat == .scaled32
        if isScaled, let raw = value.int64Value {
            let scaled = Double(raw) * scaleCoefficient
            let text: String
            if scaleDecimals > 0 {
                text = String(format: "%.\(scaleDecimals)f", scaled)
            } else {
                text = String(format: "%g", scaled)
            }
            return unit.map { "\(text) \($0)" } ?? text
        }
        return value.displayText
    }
}

public struct GBRemoteAction: Equatable, Sendable, Identifiable {
    public var cid: Int
    public var iid: Int
    public var typeCode: Int
    public var name: String
    public var description: String
    public var inputs: [Int]
    public var outputs: [Int]

    public var id: UInt16 { UInt16(cid) << 8 | UInt16(iid) }
    public var inputPIDs: [UInt8] { inputs.compactMap { UInt8(exactly: $0) } }
    public var outputPIDs: [UInt8] { outputs.compactMap { UInt8(exactly: $0) } }
}

public struct GBRemoteEvent: Equatable, Sendable, Identifiable {
    public var cid: Int
    public var iid: Int
    public var typeCode: Int
    public var name: String
    public var description: String
    public var arguments: [Int]

    public var id: UInt16 { UInt16(cid) << 8 | UInt16(iid) }
    public var argumentPIDs: [UInt8] { arguments.compactMap { UInt8(exactly: $0) } }
}

public enum GBRemoteModelParser {
    public static func parse(_ data: Data) throws -> GBRemoteModel {
        var decoder = CBORDecoder(data)
        let root = try decoder.decode()
        guard case .object(let object) = root else {
            throw InspectorError.invalidResponse("Model root is not a CBOR map")
        }
        let modelID: Data
        if case .data(let bytes)? = object["1"] {
            modelID = bytes
        } else if case .string(let text)? = object["1"], let bytes = Data(hex: text) {
            modelID = bytes
        } else {
            modelID = Data()
        }
        let description = string(object["2"]) ?? ""
        var services: [GBRemoteService] = []
        if case .array(let serviceValues)? = object["4"] {
            for value in serviceValues {
                if let service = parseService(value) {
                    services.append(service)
                }
            }
        }
        return GBRemoteModel(
            modelID: modelID,
            description: description,
            services: services.sorted { $0.iid < $1.iid }
        )
    }

    private static func parseService(_ value: GBValue) -> GBRemoteService? {
        guard case .object(let map) = value else { return nil }
        let iid = integer(map["5"]) ?? 0
        let typeCode = integer(map["6"]) ?? iid

        var properties: [GBRemoteProperty] = []
        if case .array(let list)? = map["9"] {
            properties = list.compactMap { parseProperty($0, cid: iid) }
        }
        var actions: [GBRemoteAction] = []
        if case .array(let list)? = map["10"] {
            actions = list.compactMap { parseAction($0, cid: iid) }
        }
        var events: [GBRemoteEvent] = []
        if case .array(let list)? = map["11"] {
            events = list.compactMap { parseEvent($0, cid: iid) }
        }
        return GBRemoteService(
            iid: iid,
            typeCode: typeCode,
            name: string(map["7"]) ?? "",
            description: string(map["8"]) ?? "",
            properties: properties.sorted { $0.iid < $1.iid },
            actions: actions.sorted { $0.iid < $1.iid },
            events: events.sorted { $0.iid < $1.iid }
        )
    }

    private static func parseProperty(_ value: GBValue, cid: Int) -> GBRemoteProperty? {
        guard case .object(let map) = value else { return nil }
        let iid = integer(map["12"]) ?? 0
        var accessList: [String] = []
        if case .array(let list)? = map["17"] {
            accessList = list.compactMap { string($0) }
        }
        var valueList: [GBRemoteValueListEntry] = []
        if case .array(let list)? = map["18"] {
            valueList = list.compactMap { entry in
                guard case .object(let entryMap) = entry else { return nil }
                let bit = integer(entryMap["38"])
                let entryValue = entryMap["19"]
                let desc = string(entryMap["2"]) ?? ""
                return GBRemoteValueListEntry(value: entryValue, bit: bit, description: desc)
            }
        }
        var range: GBRemoteValueRange?
        if case .object(let rangeMap)? = map["41"] {
            if let min = integer64(rangeMap["35"]), let max = integer64(rangeMap["36"]) {
                range = GBRemoteValueRange(
                    min: min,
                    max: max,
                    step: integer64(rangeMap["37"]) ?? 1,
                    scaleDecimals: integer(rangeMap["0"])
                )
            }
        } else if case .object(let rangeMap)? = map["20"] {
            if let min = integer64(rangeMap["35"]), let max = integer64(rangeMap["36"]) {
                range = GBRemoteValueRange(
                    min: min,
                    max: max,
                    step: integer64(rangeMap["37"]) ?? 1,
                    scaleDecimals: nil
                )
            }
        }
        return GBRemoteProperty(
            cid: cid,
            iid: iid,
            typeCode: integer(map["13"]) ?? iid,
            name: string(map["14"]) ?? "",
            description: string(map["15"]) ?? "",
            formatText: string(map["16"]) ?? "",
            access: accessList,
            valueList: valueList,
            valueRange: range,
            maxLength: integer(map["21"]),
            unit: string(map["32"])
        )
    }

    private static func parseAction(_ value: GBValue, cid: Int) -> GBRemoteAction? {
        guard case .object(let map) = value else { return nil }
        let iid = integer(map["21"]) ?? 0
        return GBRemoteAction(
            cid: cid,
            iid: iid,
            typeCode: integer(map["22"]) ?? iid,
            name: string(map["23"]) ?? "",
            description: string(map["24"]) ?? "",
            inputs: parseArgumentPIDs(map["25"]),
            outputs: parseArgumentPIDs(map["26"])
        )
    }

    private static func parseEvent(_ value: GBValue, cid: Int) -> GBRemoteEvent? {
        guard case .object(let map) = value else { return nil }
        let iid = integer(map["27"]) ?? 0
        return GBRemoteEvent(
            cid: cid,
            iid: iid,
            typeCode: integer(map["28"]) ?? iid,
            name: string(map["29"]) ?? "",
            description: string(map["30"]) ?? "",
            arguments: parseArgumentPIDs(map["31"])
        )
    }

    private static func parseArgumentPIDs(_ value: GBValue?) -> [Int] {
        guard case .array(let list)? = value else { return [] }
        return list.compactMap { item in
            guard case .object(let map) = item else { return nil }
            return integer(map["12"])
        }
    }

    // MARK: GBValue helpers

    private static func integer(_ value: GBValue?) -> Int? {
        integer64(value).flatMap { Int(exactly: $0) }
    }

    private static func integer64(_ value: GBValue?) -> Int64? {
        guard let value else { return nil }
        return value.int64Value
    }

    private static func string(_ value: GBValue?) -> String? {
        guard let value else { return nil }
        if case .string(let text) = value { return text }
        return nil
    }
}
