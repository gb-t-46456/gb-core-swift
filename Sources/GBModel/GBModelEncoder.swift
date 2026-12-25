import Foundation
import GBCodec

/// Encodes a device template/product into the Part 4 thing-model dataset
/// (CBOR, Appendix C key dictionary).
public enum GBModelEncoder {
    public static func encode(template: GBDeviceTemplate, modelID: Data) throws -> Data {
        try encode(
            type: template.type,
            description: template.description,
            services: template.services,
            modelID: modelID
        )
    }

    public static func encode(product: GBProductDefinition, modelID: Data) throws -> Data {
        try encode(
            type: product.type,
            description: product.description,
            services: product.services,
            modelID: modelID
        )
    }

    private static func encode(
        type: String,
        description: LocalizedText,
        services: [GBServiceTemplate],
        modelID: Data
    ) throws -> Data {
        var root: [String: GBValue] = [
            "1": .data(modelID),
            "4": .array(services.sorted { $0.iid < $1.iid }.map { encodeService($0) })
        ]
        let desc = description.localized(.zhCN)
        if !desc.isEmpty { root["2"] = .string(desc) }
        return try CBOR.encode(.object(root))
    }

    private static func encodeService(_ service: GBServiceTemplate) -> GBValue {
        let name = GBNaming.name(fromTypeURN: service.type)
        let typeCode = GBNaming.typeCode(fromTypeURN: service.type) ?? service.iid
        var map: [String: GBValue] = [
            "5": .unsigned(UInt64(service.iid)),
            "6": .unsigned(UInt64(typeCode)),
            "7": .string(GBNaming.upperCamelCase(name)),
            "8": .string(service.description.localized(.zhCN)),
            "9": .array(service.properties.sorted { $0.iid < $1.iid }.map { encodeProperty($0) })
        ]
        if !service.actions.isEmpty {
            map["10"] = .array(service.actions.sorted { $0.iid < $1.iid }.map { encodeAction($0, service: service) })
        }
        if !service.events.isEmpty {
            map["11"] = .array(service.events.sorted { $0.iid < $1.iid }.map { encodeEvent($0, service: service) })
        }
        return .object(map)
    }

    private static func encodeProperty(_ property: GBPropertyTemplate) -> GBValue {
        let name = GBNaming.name(fromTypeURN: property.type)
        let typeCode = GBNaming.typeCode(fromTypeURN: property.type) ?? property.iid
        var map: [String: GBValue] = [
            "12": .unsigned(UInt64(property.iid)),
            "13": .unsigned(UInt64(typeCode)),
            "14": .string(GBValuation.safeName(name)),
            "15": .string(property.description.localized(.zhCN)),
            "16": .string(property.format),
            "17": .array(property.parsedAccess.part4Names.map { .string($0) })
        ]
        if let valueList = property.valueList, !valueList.isEmpty {
            let isBitmap = property.parsedFormat == .bitmask8 || property.parsedFormat == .bitmask16
            map["18"] = .array(valueList.enumerated().map { index, entry in
                var item: [String: GBValue] = [
                    "2": .string(entry.description?.localized(.zhCN) ?? "")
                ]
                if isBitmap {
                    item["38"] = .unsigned(UInt64(entry.bit ?? Int(entry.effectiveValue?.uint64Value ?? UInt64(index))))
                } else if let value = entry.effectiveValue {
                    item["19"] = value
                }
                return .object(item)
            })
        }
        if let range = property.valueRange, range.count >= 2 {
            let step = range.count >= 3 ? range[2] : 1
            let isScaled = property.parsedFormat == .scaled16 || property.parsedFormat == .scaled32
            var rangeMap: [String: GBValue] = [
                "35": .signed(range[0]),
                "36": .signed(range[1]),
                "37": .signed(step)
            ]
            if isScaled {
                rangeMap["0"] = .unsigned(UInt64(max(0, property.scaleDecimals)))
                map["41"] = .object(rangeMap)
            } else {
                map["20"] = .object(rangeMap)
            }
        }
        if let unit = property.unit, !unit.isEmpty {
            map["32"] = .string(unit)
        }
        if let maxLength = property.maxLength {
            map["21"] = .unsigned(UInt64(maxLength))
        }
        return .object(map)
    }

    private static func encodeAction(_ action: GBActionTemplate, service: GBServiceTemplate) -> GBValue {
        let name = GBNaming.name(fromTypeURN: action.type)
        let typeCode = GBNaming.typeCode(fromTypeURN: action.type) ?? action.iid
        var map: [String: GBValue] = [
            "21": .unsigned(UInt64(action.iid)),
            "22": .unsigned(UInt64(typeCode)),
            "23": .string(GBNaming.camelCase(name)),
            "24": .string(action.description.localized(.zhCN)),
            "25": .array(action.input.compactMap { argument -> GBValue? in
                guard let property = service.property(forTypeURN: argument.type) else { return nil }
                return .object(["12": .unsigned(UInt64(property.iid))])
            })
        ]
        if !action.output.isEmpty {
            map["26"] = .array(action.output.compactMap { argument -> GBValue? in
                guard let property = service.property(forTypeURN: argument.type) else { return nil }
                return .object(["12": .unsigned(UInt64(property.iid))])
            })
        }
        return .object(map)
    }

    private static func encodeEvent(_ event: GBEventTemplate, service: GBServiceTemplate) -> GBValue {
        let name = GBNaming.name(fromTypeURN: event.type)
        let typeCode = GBNaming.typeCode(fromTypeURN: event.type) ?? event.iid
        let arguments: [GBValue] = event.arguments.compactMap { argument in
            guard let property = service.property(forTypeURN: argument.type) else { return nil }
            return .object(["12": .unsigned(UInt64(property.iid))])
        }
        return .object([
            "27": .unsigned(UInt64(event.iid)),
            "28": .unsigned(UInt64(typeCode)),
            "29": .string(GBNaming.camelCase(name)),
            "30": .string(event.description.localized(.zhCN)),
            "31": .array(arguments)
        ])
    }
}

private enum GBValuation {
    static func safeName(_ text: String) -> String {
        text.replacingOccurrences(of: " ", with: "-")
    }
}
