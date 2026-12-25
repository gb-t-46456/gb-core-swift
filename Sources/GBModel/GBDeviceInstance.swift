import Foundation
import GBCodec

/// Runtime property value container, mirroring xiot-core `PropertyValue`:
/// holds the initial/default value and the current value.
public struct GBPropertyValue: Equatable, Sendable {
    public var current: GBValue
    public var lastUpdated: Date

    public init(current: GBValue, lastUpdated: Date = Date()) {
        self.current = current
        self.lastUpdated = lastUpdated
    }
}

/// Runtime property instance, mirroring xiot-core `instance/Property`.
public final class GBProperty {
    public let iid: Int
    public let serviceIID: Int
    public let type: String
    public let definition: GBPropertyTemplate
    public internal(set) var value: GBPropertyValue

    public var description: LocalizedText { definition.description }
    public var format: GBFormat { definition.parsedFormat }
    public var access: GBAccess { definition.parsedAccess }
    public var constraint: GBPropertyConstraint { definition.constraint }
    public var unit: String? { definition.unit }
    public var scale: Double? { definition.scale }

    /// CID+PID tag used on the business interface.
    public var tag: UInt16 { UInt16(serviceIID) << 8 | UInt16(iid) }

    public var name: String { GBNaming.name(fromTypeURN: type) }

    public init(serviceIID: Int, definition: GBPropertyTemplate, initialValue: GBValue? = nil) {
        self.iid = definition.iid
        self.serviceIID = serviceIID
        self.type = definition.type
        self.definition = definition
        let initial = initialValue ?? GBDeviceInstance.defaultValue(for: definition)
        self.value = GBPropertyValue(current: initial)
    }

    public var isReadable: Bool { access.contains(.read) }
    public var isWritable: Bool { access.contains(.write) }
    public var isNotifiable: Bool { access.contains(.notify) }

    /// Raw wire value (raw integers for scaled formats).
    public var rawValue: GBValue { value.current }

    /// Display value after applying the property's scale coefficient.
    public var displayValue: GBValue {
        guard format == .scaled16 || format == .scaled32, let raw = value.current.int64Value else {
            return value.current
        }
        let scaled = Double(raw) * definition.scaleCoefficient
        return .double(scaled)
    }

    public func setValue(_ newValue: GBValue) throws {
        guard isWritable || access.contains(.argument) else {
            throw GBInstanceError.notWritable("CID=\(serviceIID) PID=\(iid)")
        }
        try validate(newValue)
        value = GBPropertyValue(current: newValue)
    }

    /// Validates a value against format and declaration constraints.
    public func validate(_ newValue: GBValue) throws {
        let formatOK: Bool
        switch format {
        case .bool: formatOK = newValue.boolValue != nil
        case .uint8: formatOK = newValue.uint64Value.map { $0 <= UInt8.max } ?? false
        case .uint16, .bitmask16: formatOK = newValue.uint64Value.map { $0 <= UInt16.max } ?? false
        case .uint32: formatOK = newValue.uint64Value.map { $0 <= UInt32.max } ?? false
        case .bitmask8: formatOK = newValue.uint64Value.map { $0 <= UInt8.max } ?? false
        case .int8: formatOK = newValue.int64Value.map { $0 >= Int8.min && $0 <= Int8.max } ?? false
        case .int16: formatOK = newValue.int64Value.map { $0 >= Int16.min && $0 <= Int16.max } ?? false
        case .int32: formatOK = newValue.int64Value.map { $0 >= Int32.min && $0 <= Int32.max } ?? false
        case .scaled16: formatOK = newValue.int64Value.map { $0 >= Int16.min && $0 <= Int16.max } ?? false
        case .scaled32: formatOK = newValue.int64Value.map { $0 >= Int32.min && $0 <= Int32.max } ?? false
        case .string:
            if let text = newValue.stringValue {
                if let maxLength = definition.maxLength { formatOK = text.utf8.count <= maxLength } else { formatOK = true }
            } else {
                formatOK = false
            }
        case .uint8Array: formatOK = true
        }
        guard formatOK else { throw GBInstanceError.invalidValue("格式不符 \(format.rawValue)") }
        guard constraint.validate(newValue, format: format) else {
            throw GBInstanceError.constraintViolation("值超出声明范围")
        }
    }

    public var wireValueData: Data {
        get throws {
            try GBValueCodec.encode(value.current, format: format, scaleByte: definition.scaleDecimals)
        }
    }
}

public final class GBActionInstance {
    public let iid: Int
    public let serviceIID: Int
    public let type: String
    public let definition: GBActionTemplate
    public var handler: (([UInt8: GBValue]) throws -> [UInt8: GBValue])?

    public var description: LocalizedText { definition.description }
    public var name: String { GBNaming.name(fromTypeURN: type) }
    public var tag: UInt16 { UInt16(serviceIID) << 8 | UInt16(iid) }

    public init(serviceIID: Int, definition: GBActionTemplate, handler: (([UInt8: GBValue]) throws -> [UInt8: GBValue])? = nil) {
        self.iid = definition.iid
        self.serviceIID = serviceIID
        self.type = definition.type
        self.definition = definition
        self.handler = handler
    }
}

public final class GBEventInstance {
    public let iid: Int
    public let serviceIID: Int
    public let type: String
    public let definition: GBEventTemplate

    public var description: LocalizedText { definition.description }
    public var name: String { GBNaming.name(fromTypeURN: type) }
    public var tag: UInt16 { UInt16(serviceIID) << 8 | UInt16(iid) }

    public init(serviceIID: Int, definition: GBEventTemplate) {
        self.iid = definition.iid
        self.serviceIID = serviceIID
        self.type = definition.type
        self.definition = definition
    }
}

public final class GBService {
    public let iid: Int
    public let type: String
    public let description: LocalizedText
    public let template: GBServiceTemplate
    public private(set) var properties: [Int: GBProperty] = [:]
    public private(set) var actions: [Int: GBActionInstance] = [:]
    public private(set) var events: [Int: GBEventInstance] = [:]

    public var name: String { GBNaming.name(fromTypeURN: type) }

    public init(template: GBServiceTemplate, actionHandlers: [UInt16: ([UInt8: GBValue]) throws -> [UInt8: GBValue]] = [:]) {
        self.iid = template.iid
        self.type = template.type
        self.description = template.description
        self.template = template
        for propertyTemplate in template.properties {
            properties[propertyTemplate.iid] = GBProperty(serviceIID: template.iid, definition: propertyTemplate)
        }
        for actionTemplate in template.actions {
            let tag = UInt16(template.iid) << 8 | UInt16(actionTemplate.iid)
            actions[actionTemplate.iid] = GBActionInstance(
                serviceIID: template.iid,
                definition: actionTemplate,
                handler: actionHandlers[tag]
            )
        }
        for eventTemplate in template.events {
            events[eventTemplate.iid] = GBEventInstance(serviceIID: template.iid, definition: eventTemplate)
        }
    }
}

/// Runtime device instance, mirroring xiot-core `DeviceInstance`.
public final class GBDeviceInstance {
    public let type: String
    public let description: LocalizedText
    public let services: [Int: GBService]

    public init(
        type: String,
        description: LocalizedText,
        services templates: [GBServiceTemplate],
        actionHandlers: [UInt16: ([UInt8: GBValue]) throws -> [UInt8: GBValue]] = [:]
    ) {
        self.type = type
        self.description = description
        var map: [Int: GBService] = [:]
        for template in templates {
            map[template.iid] = GBService(template: template, actionHandlers: actionHandlers)
        }
        self.services = map
    }

    public convenience init(template: GBDeviceTemplate, actionHandlers: [UInt16: ([UInt8: GBValue]) throws -> [UInt8: GBValue]] = [:]) {
        self.init(type: template.type, description: template.description, services: template.services, actionHandlers: actionHandlers)
    }

    public convenience init(product: GBProductDefinition, actionHandlers: [UInt16: ([UInt8: GBValue]) throws -> [UInt8: GBValue]] = [:]) {
        self.init(type: product.type, description: product.description, services: product.services, actionHandlers: actionHandlers)
    }

    public var sortedServices: [GBService] {
        services.values.sorted { $0.iid < $1.iid }
    }

    public func property(cid: Int, pid: Int) -> GBProperty? {
        services[cid]?.properties[pid]
    }

    public func property(tag: UInt16) -> GBProperty? {
        property(cid: Int(tag >> 8), pid: Int(tag & 0xFF))
    }

    public func action(cid: Int, aid: Int) -> GBActionInstance? {
        services[cid]?.actions[aid]
    }

    public func event(cid: Int, eid: Int) -> GBEventInstance? {
        services[cid]?.events[eid]
    }

    public var allProperties: [GBProperty] {
        sortedServices.flatMap { service in
            service.properties.values.sorted { $0.iid < $1.iid }
        }
    }

    public func resetDefaults() {
        for property in allProperties {
            property.value = GBPropertyValue(current: GBDeviceInstance.defaultValue(for: property.definition))
        }
    }

    public static func defaultValue(for definition: GBPropertyTemplate) -> GBValue {
        let format = definition.parsedFormat
        switch format {
        case .bool:
            return .bool(false)
        case .uint8, .uint16, .uint32, .bitmask8, .bitmask16:
            if let range = definition.valueRange, let min = range.first, min >= 0 {
                return .unsigned(UInt64(min))
            }
            return .unsigned(0)
        case .int8, .int16, .int32, .scaled16, .scaled32:
            if let range = definition.valueRange, let min = range.first {
                return .signed(min)
            }
            return .signed(0)
        case .string:
            if definition.type.contains("firm-version") {
                return .string("1.0.0")
            }
            if definition.type.contains("model") {
                return .string("GB-SIM")
            }
            return .string("")
        case .uint8Array:
            return .data(Data())
        }
    }
}

public enum GBInstanceError: Error, CustomStringConvertible {
    case notWritable(String)
    case invalidValue(String)
    case constraintViolation(String)
    case actionNotFound(String)
    case actionFailed(UInt16)

    public var description: String {
        switch self {
        case .notWritable(let detail): return "属性不可写：\(detail)"
        case .invalidValue(let detail): return "属性值非法：\(detail)"
        case .constraintViolation(let detail): return "属性值约束校验失败：\(detail)"
        case .actionNotFound(let detail): return "方法不存在：\(detail)"
        case .actionFailed(let code): return "方法执行失败，反馈码 \(code)"
        }
    }
}

/// Extracts the kebab-case name from a GB type URN.
public enum GBNaming {
    public static func name(fromTypeURN urn: String) -> String {
        let parts = urn.split(separator: ":").map(String.init)
        guard parts.count >= 4 else { return urn }
        return parts[3]
    }

    public static func typeCode(fromTypeURN urn: String) -> Int? {
        let parts = urn.split(separator: ":").map(String.init)
        guard parts.count >= 5 else { return nil }
        return Int(parts[4], radix: 16)
    }

    /// Converts kebab-case to lowerCamelCase, matching Part 4 names.
    public static func camelCase(_ text: String) -> String {
        let pieces = text.split(whereSeparator: { $0 == "-" || $0 == "_" || $0 == " " })
        guard let first = pieces.first else { return text }
        return String(first).lowercased() + pieces.dropFirst().map { $0.prefix(1).uppercased() + $0.dropFirst() }.joined()
    }

    /// Converts kebab-case to UpperCamelCase, matching Part 4 capability names.
    public static func upperCamelCase(_ text: String) -> String {
        camelCase(text).prefix(1).uppercased() + camelCase(text).dropFirst()
    }
}
