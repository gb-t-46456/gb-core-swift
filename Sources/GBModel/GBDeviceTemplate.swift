import Foundation
import GBCodec

// MARK: - Device type / category

/// Parsed device type URN, e.g.
/// `urn:gb-t-46456:device:color-lighting:00000000:gb:color-lighting:1`.
public struct GBDeviceTypeInfo: Equatable, Sendable {
    public let urn: String
    public let slug: String
    public let codeHex: String

    public init?(urn: String) {
        let parts = urn.split(separator: ":").map(String.init)
        guard parts.count >= 5, parts[0] == "urn", parts[2] == "device" else { return nil }
        slug = parts[3]
        codeHex = parts[4]
        self.urn = urn
    }

    /// CategoryID is the two ASCII characters encoded in the low 4 hex digits
    /// of the device type code (e.g. `00005730` → `"W0"`). Placeholder
    /// `00000000` maps to `"00"`.
    public var categoryID: String {
        let hex = codeHex.count >= 4 ? String(codeHex.suffix(4)) : codeHex
        guard hex.count == 4, let value = UInt16(hex, radix: 16) else { return "00" }
        let high = UInt8((value >> 8) & 0xFF)
        let low = UInt8(value & 0xFF)
        guard (0x20...0x7E).contains(high), (0x20...0x7E).contains(low) else { return "00" }
        return String(bytes: [high, low], encoding: .ascii) ?? "00"
    }

    public var categoryCodeBytes: Data {
        Data(categoryID.utf8.prefix(3))
    }

    /// Part 4 section 5.2 modelID: 1-byte standard version (0x00), 3-byte
    /// vendor code, product type, major, minor, and the vendor custom
    /// section (version 1, length 0).
    public func modelID(vendorCode: String = "GBS", productType: UInt8? = nil, major: UInt8 = 1, minor: UInt8 = 0) -> Data {
        let vendorBytes = Array(vendorCode.utf8.prefix(3)) + Array(repeating: 0, count: max(0, 3 - vendorCode.utf8.count))
        let typeByte = productType ?? UInt8((Int(categoryID.utf8.first ?? 0x30) + categoryID.utf8.reduce(0) { $0 + Int($1) }) & 0xFF)
        var data = Data([0x00])
        data.append(contentsOf: vendorBytes.prefix(3))
        data.append(typeByte)
        data.append(major)
        data.append(minor)
        data.append(0x01) // vendor internal model version
        data.append(0x00) // custom payload length
        return data
    }
}

/// Category lookup backed by the specification catalog.
public struct GBCategoryIndex: Sendable {
    private let categories: [String: GBDeviceDefinition]

    public init(specification: GBSpecification) {
        var map: [String: GBDeviceDefinition] = [:]
        for device in specification.devices.values {
            let info = GBDeviceTypeInfo(urn: "urn:gb-t-46456:device:\(device.code):00000000")
            map[info?.categoryID ?? "00"] = device
        }
        categories = map
    }

    public func definition(forCategoryID id: String) -> GBDeviceDefinition? {
        categories[id]
    }
}

// MARK: - Template / product inline definitions

public struct GBDeviceTemplate: Codable, Sendable, Identifiable {
    public var type: String
    public var lifecycle: String?
    public var description: LocalizedText
    public var services: [GBServiceTemplate]

    public var id: String { type }
    public var typeInfo: GBDeviceTypeInfo? { GBDeviceTypeInfo(urn: type) }
    public var slug: String { typeInfo?.slug ?? type }

    public func service(iid: Int) -> GBServiceTemplate? {
        services.first { $0.iid == iid }
    }
}

/// Product definition (产品定义): a concrete product's device instance
/// description. Mirrors xiot-core `DeviceInstance` / the prepared product
/// JSON files.
public struct GBProductDefinition: Codable, Sendable, Identifiable {
    public var type: String
    public var description: LocalizedText
    public var services: [GBServiceTemplate]

    public var id: String { type }
    public var typeInfo: GBDeviceTypeInfo? { GBDeviceTypeInfo(urn: type) }
    public var slug: String { typeInfo?.slug ?? type }
}

public struct GBServiceTemplate: Codable, Sendable, Identifiable {
    public var iid: Int
    public var type: String
    public var description: LocalizedText
    public var required: Bool?
    public var propertyAddable: Bool?
    public var actionAddable: Bool?
    public var eventAddable: Bool?
    public var properties: [GBPropertyTemplate]
    public var actions: [GBActionTemplate]
    public var events: [GBEventTemplate]

    public var id: Int { iid }
    public var isRequired: Bool { required ?? true }
    public var isPropertyAddable: Bool { propertyAddable ?? false }
    public var isActionAddable: Bool { actionAddable ?? false }
    public var isEventAddable: Bool { eventAddable ?? false }

    public func property(iid: Int) -> GBPropertyTemplate? {
        properties.first { $0.iid == iid }
    }

    public func property(forTypeURN urn: String) -> GBPropertyTemplate? {
        properties.first { GBSpecification.stripSuffix($0.type) == GBSpecification.stripSuffix(urn) }
    }

    public func action(iid: Int) -> GBActionTemplate? {
        actions.first { $0.iid == iid }
    }

    public func event(iid: Int) -> GBEventTemplate? {
        events.first { $0.iid == iid }
    }

    enum CodingKeys: String, CodingKey {
        case iid, type, description, properties, actions, events
        case required = "x-required"
        case propertyAddable = "x-property-addable"
        case actionAddable = "x-action-addable"
        case eventAddable = "x-event-addable"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        iid = try container.decode(Int.self, forKey: .iid)
        type = try container.decode(String.self, forKey: .type)
        description = try container.decodeIfPresent(LocalizedText.self, forKey: .description) ?? LocalizedText()
        required = try container.decodeIfPresent(Bool.self, forKey: .required)
        propertyAddable = try container.decodeIfPresent(Bool.self, forKey: .propertyAddable)
        actionAddable = try container.decodeIfPresent(Bool.self, forKey: .actionAddable)
        eventAddable = try container.decodeIfPresent(Bool.self, forKey: .eventAddable)
        properties = try container.decodeIfPresent([GBPropertyTemplate].self, forKey: .properties) ?? []
        actions = try container.decodeIfPresent([GBActionTemplate].self, forKey: .actions) ?? []
        events = try container.decodeIfPresent([GBEventTemplate].self, forKey: .events) ?? []
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(iid, forKey: .iid)
        try container.encode(type, forKey: .type)
        try container.encode(description, forKey: .description)
        try container.encodeIfPresent(required, forKey: .required)
        try container.encodeIfPresent(propertyAddable, forKey: .propertyAddable)
        try container.encodeIfPresent(actionAddable, forKey: .actionAddable)
        try container.encodeIfPresent(eventAddable, forKey: .eventAddable)
        try container.encode(properties, forKey: .properties)
        try container.encode(actions, forKey: .actions)
        try container.encode(events, forKey: .events)
    }
}

public struct GBPropertyTemplate: Codable, Sendable, Identifiable {
    public var iid: Int
    public var type: String
    public var description: LocalizedText
    public var required: Bool?
    public var access: [String]
    public var format: String
    public var valueList: [GBValueListEntry]?
    public var valueRange: [Int64]?
    public var unit: String?
    public var scale: Double?
    public var maxLength: Int?

    public var id: Int { iid }
    public var parsedFormat: GBFormat { GBFormat.parse(format) ?? .string }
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

    /// Number of decimal places encoded in the wire scale byte. Template
    /// `scale` is a coefficient (0.1 means 1 decimal place).
    public var scaleDecimals: Int {
        guard let scale, scale > 0 else { return 0 }
        let decimals = -log10(scale)
        return max(0, Int(decimals.rounded()))
    }

    /// Coefficient (10^-scaleDecimals) applied to raw wire values for display.
    public var scaleCoefficient: Double {
        pow(10, -Double(scaleDecimals))
    }

    enum CodingKeys: String, CodingKey {
        case iid, type, description, access, format, unit, scale
        case required = "x-required"
        case valueList = "value-list"
        case valueRange = "value-range"
        case maxLength = "max-length"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        iid = try container.decode(Int.self, forKey: .iid)
        type = try container.decode(String.self, forKey: .type)
        description = try container.decodeIfPresent(LocalizedText.self, forKey: .description) ?? LocalizedText()
        required = try container.decodeIfPresent(Bool.self, forKey: .required)
        access = try container.decodeIfPresent([String].self, forKey: .access) ?? []
        format = try container.decodeIfPresent(String.self, forKey: .format) ?? "string"
        valueList = try container.decodeIfPresent([GBValueListEntry].self, forKey: .valueList)
        valueRange = try container.decodeIfPresent([Int64].self, forKey: .valueRange)
        unit = try container.decodeIfPresent(String.self, forKey: .unit)
        scale = try container.decodeIfPresent(Double.self, forKey: .scale)
        maxLength = try container.decodeIfPresent(Int.self, forKey: .maxLength)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(iid, forKey: .iid)
        try container.encode(type, forKey: .type)
        try container.encode(description, forKey: .description)
        try container.encodeIfPresent(required, forKey: .required)
        try container.encode(access, forKey: .access)
        try container.encode(format, forKey: .format)
        try container.encodeIfPresent(valueList, forKey: .valueList)
        try container.encodeIfPresent(valueRange, forKey: .valueRange)
        try container.encodeIfPresent(unit, forKey: .unit)
        try container.encodeIfPresent(scale, forKey: .scale)
        try container.encodeIfPresent(maxLength, forKey: .maxLength)
    }
}

public struct GBActionTemplate: Codable, Sendable, Identifiable {
    public var iid: Int
    public var type: String
    public var description: LocalizedText
    public var required: Bool?
    public var input: [GBArgumentDefinition]
    public var output: [GBArgumentDefinition]

    public var id: Int { iid }

    enum CodingKeys: String, CodingKey {
        case iid, type, description
        case required = "x-required"
        case input = "in"
        case output = "out"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        iid = try container.decode(Int.self, forKey: .iid)
        type = try container.decode(String.self, forKey: .type)
        description = try container.decodeIfPresent(LocalizedText.self, forKey: .description) ?? LocalizedText()
        required = try container.decodeIfPresent(Bool.self, forKey: .required)
        input = try container.decodeIfPresent([GBArgumentDefinition].self, forKey: .input) ?? []
        output = try container.decodeIfPresent([GBArgumentDefinition].self, forKey: .output) ?? []
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(iid, forKey: .iid)
        try container.encode(type, forKey: .type)
        try container.encode(description, forKey: .description)
        try container.encodeIfPresent(required, forKey: .required)
        try container.encode(input, forKey: .input)
        try container.encode(output, forKey: .output)
    }
}

public struct GBEventTemplate: Codable, Sendable, Identifiable {
    public var iid: Int
    public var type: String
    public var description: LocalizedText
    public var required: Bool?
    public var arguments: [GBArgumentDefinition]

    public var id: Int { iid }

    enum CodingKeys: String, CodingKey {
        case iid, type, description, arguments
        case required = "x-required"
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        iid = try container.decode(Int.self, forKey: .iid)
        type = try container.decode(String.self, forKey: .type)
        description = try container.decodeIfPresent(LocalizedText.self, forKey: .description) ?? LocalizedText()
        required = try container.decodeIfPresent(Bool.self, forKey: .required)
        arguments = try container.decodeIfPresent([GBArgumentDefinition].self, forKey: .arguments) ?? []
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(iid, forKey: .iid)
        try container.encode(type, forKey: .type)
        try container.encode(description, forKey: .description)
        try container.encodeIfPresent(required, forKey: .required)
        try container.encode(arguments, forKey: .arguments)
    }
}

// MARK: - Catalogs

public struct GBTemplateCatalog: Sendable {
    public struct Entry: Sendable, Identifiable, Equatable {
        public let slug: String
        public let name: String
        public let description: LocalizedText
        public let resourceName: String
        public var id: String { slug }
    }

    public static func loadBundled() -> GBTemplateCatalog {
        GBTemplateCatalog(resourceDirectory: "templates")
    }

    public static func loadBundledProducts() -> GBTemplateCatalog {
        GBTemplateCatalog(resourceDirectory: "products")
    }

    public let entries: [Entry]
    private let directory: String

    public init(resourceDirectory: String) {
        directory = resourceDirectory
        let urls = Bundle.module.urls(forResourcesWithExtension: "json", subdirectory: resourceDirectory) ?? []
        var result: [Entry] = []
        for url in urls {
            let slug = url.deletingPathExtension().lastPathComponent
            guard let data = try? Data(contentsOf: url),
                  let template = try? JSONDecoder().decode(GBDeviceTemplate.self, from: data) else { continue }
            result.append(Entry(
                slug: slug,
                name: template.description.localized(.enUS),
                description: template.description,
                resourceName: slug
            ))
        }
        entries = result.sorted { $0.slug.localizedCaseInsensitiveCompare($1.slug) == .orderedAscending }
    }

    public func template(slug: String) throws -> GBDeviceTemplate {
        guard let url = Bundle.module.url(forResource: slug, withExtension: "json", subdirectory: directory) else {
            throw GBModelError.resourceNotFound("\(directory)/\(slug).json")
        }
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode(GBDeviceTemplate.self, from: data)
    }

    public func productDefinition(slug: String) throws -> GBProductDefinition {
        guard let url = Bundle.module.url(forResource: slug, withExtension: "json", subdirectory: directory) else {
            throw GBModelError.resourceNotFound("\(directory)/\(slug).json")
        }
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode(GBProductDefinition.self, from: data)
    }
}

public enum GBModelError: Error, CustomStringConvertible {
    case resourceNotFound(String)
    case invalidModel(String)

    public var description: String {
        switch self {
        case .resourceNotFound(let path): return "找不到模型资源：\(path)"
        case .invalidModel(let reason): return "物模型非法：\(reason)"
        }
    }
}
