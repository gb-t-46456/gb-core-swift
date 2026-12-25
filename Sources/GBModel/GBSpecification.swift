import Foundation
import GBCodec

/// Product specification (产品规范): the catalog of reusable device, service,
/// property, action and event definitions. Mirrors xiot-core `definition/*`
/// and `GBSpecification` in the prepared `gb-spec.json` resource.
public struct GBSpecification: Codable, Sendable {
    public var namespace: GBNamespaceDefinition
    public var devices: [String: GBDeviceDefinition]
    public var services: [String: GBServiceDefinition]
    public var properties: [String: GBPropertyDefinition]
    public var actions: [String: GBActionDefinition]
    public var events: [String: GBEventDefinition]
    public var formats: [String: GBFormatDefinition]
    public var units: [String: GBUnitDefinition]

    public init(
        namespace: GBNamespaceDefinition,
        devices: [String: GBDeviceDefinition],
        services: [String: GBServiceDefinition],
        properties: [String: GBPropertyDefinition],
        actions: [String: GBActionDefinition],
        events: [String: GBEventDefinition],
        formats: [String: GBFormatDefinition],
        units: [String: GBUnitDefinition]
    ) {
        self.namespace = namespace
        self.devices = devices
        self.services = services
        self.properties = properties
        self.actions = actions
        self.events = events
        self.formats = formats
        self.units = units
    }

    public static func loadBundled() throws -> GBSpecification {
        guard let url = Bundle.module.url(forResource: "gb-spec", withExtension: "json") else {
            throw GBCodecError.invalidValue("缺少内置产品规范 gb-spec.json")
        }
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode(GBSpecification.self, from: data)
    }

    /// Resolves a definition URN such as `urn:gb-t-46456:property:on:00000065`
    /// without the template suffix.
    public func propertyDefinition(forTypeURN urn: String) -> GBPropertyDefinition? {
        let base = GBSpecification.stripSuffix(urn)
        if let direct = properties[base] { return direct }
        // URN key in gb-spec is `<name>` or `<name>:<8hex>`; try the last two
        // colon-separated components.
        let parts = base.split(separator: ":").map(String.init)
        guard parts.count >= 4 else { return nil }
        let name = parts[parts.count - 2]
        let code = parts[parts.count - 1]
        return properties["\(name):\(code)"] ?? properties[name]
    }

    public func serviceDefinition(forTypeURN urn: String) -> GBServiceDefinition? {
        let base = GBSpecification.stripSuffix(urn)
        let parts = base.split(separator: ":").map(String.init)
        return parts.last.flatMap { services[$0] }
    }

    public func actionDefinition(forTypeURN urn: String) -> GBActionDefinition? {
        let base = GBSpecification.stripSuffix(urn)
        let parts = base.split(separator: ":").map(String.init)
        guard parts.count >= 4 else { return nil }
        let name = parts[parts.count - 2]
        let code = parts[parts.count - 1]
        return actions["\(name):\(code)"] ?? actions[name]
    }

    public func eventDefinition(forTypeURN urn: String) -> GBEventDefinition? {
        let base = GBSpecification.stripSuffix(urn)
        let parts = base.split(separator: ":").map(String.init)
        guard parts.count >= 4 else { return nil }
        let name = parts[parts.count - 2]
        let code = parts[parts.count - 1]
        return events["\(name):\(code)"] ?? events[name]
    }

    static func stripSuffix(_ urn: String) -> String {
        // Templates append `:<vendor>:<model>:<version>` after the 8-hex code.
        let parts = urn.split(separator: ":").map(String.init)
        guard parts.count >= 6 else { return urn }
        // urn:gb-t-46456:<kind>:<name>:<8hex>[:<vendor>:<model>:<version>]
        return parts[0..<5].joined(separator: ":")
    }
}

public struct GBNamespaceDefinition: Codable, Sendable {
    public var code: String
    public var organization: String
    public var visibility: String?
    public var description: LocalizedText?
}

public struct GBDeviceDefinition: Codable, Sendable {
    public var code: String
    public var value: Int?
    public var lifecycle: String?
    public var description: LocalizedText
}

public struct GBServiceDefinition: Codable, Sendable {
    public var code: String
    public var value: Int?
    public var description: LocalizedText
    public var requiredProperties: [String]
    public var optionalProperties: [String]
    public var requiredActions: [String]
    public var optionalActions: [String]
    public var requiredEvents: [String]
    public var optionalEvents: [String]

    enum CodingKeys: String, CodingKey {
        case code, value, description
        case requiredProperties = "required-properties"
        case optionalProperties = "optional-properties"
        case requiredActions = "required-actions"
        case optionalActions = "optional-actions"
        case requiredEvents = "required-events"
        case optionalEvents = "optional-events"
    }
}

public struct GBPropertyDefinition: Codable, Sendable {
    public var code: String
    public var value: Int?
    public var description: LocalizedText
    public var format: String
    public var access: [String]
    public var valueList: [GBValueListEntry]?
    public var valueRange: [Int64]?
    public var unit: String?
    public var scale: Double?
    public var maxLength: Int?

    enum CodingKeys: String, CodingKey {
        case code, value, description, format, access, unit, scale
        case valueList = "value-list"
        case valueRange = "value-range"
        case maxLength = "max-length"
    }

    public var parsedFormat: GBFormat {
        GBFormat.parse(format) ?? .string
    }

    public var parsedAccess: GBAccess {
        var result: GBAccess = []
        for name in access {
            switch name.lowercased() {
            case "read", "r": result.insert(.read)
            case "write", "w": result.insert(.write)
            case "notify", "u": result.insert(.notify)
            case "argument", "a": result.insert(.argument)
            default: break
            }
        }
        return result
    }

    public var constraint: GBPropertyConstraint {
        if let valueList, !valueList.isEmpty {
            return .valueList(valueList.compactMap(\.effectiveValue))
        }
        if let valueRange, valueRange.count >= 2 {
            let step = valueRange.count >= 3 ? valueRange[2] : 1
            return .valueRange(min: valueRange[0], max: valueRange[1], step: step)
        }
        return .none
    }
}

public struct GBActionDefinition: Codable, Sendable {
    public var code: String
    public var value: Int?
    public var description: LocalizedText
    public var input: [GBArgumentDefinition]
    public var output: [GBArgumentDefinition]

    enum CodingKeys: String, CodingKey {
        case code, value, description
        case input = "in"
        case output = "out"
    }
}

public struct GBEventDefinition: Codable, Sendable {
    public var code: String
    public var value: Int?
    public var description: LocalizedText
    public var arguments: [GBArgumentDefinition]
}

public struct GBArgumentDefinition: Codable, Sendable {
    public var type: String
    public var repeatRange: [Int]?

    public init(type: String, repeatRange: [Int]? = nil) {
        self.type = type
        self.repeatRange = repeatRange
    }

    enum CodingKeys: String, CodingKey {
        case type
        case repeatRange = "repeat"
    }

    public var minRepeat: Int { repeatRange?.first ?? 1 }
    public var maxRepeat: Int { repeatRange?.last ?? 1 }
}

public struct GBFormatDefinition: Codable, Sendable {
    public var code: String
    public var value: Int?
    public var lifecycle: String?
    public var description: LocalizedText
}

public struct GBUnitDefinition: Codable, Sendable {
    public var code: String
    public var value: Int?
    public var lifecycle: String?
    public var description: LocalizedText
    public var symbol: String?
}
