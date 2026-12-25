import Foundation
import GBCodec

/// One persisted ACL entry (table 8-5-16).
public struct GBACLRecord: Codable, Equatable, Sendable {
    public var cfgLTKID: Data
    public var ltkID: Data
    public var ltk: Data
    public var permission: UInt8
    public var ctrID: Data
    public var unitID: Data
    public var unitName: Data

    public init(
        cfgLTKID: Data,
        ltkID: Data,
        ltk: Data,
        permission: UInt8,
        ctrID: Data = GBStackConstants.specialCtrID,
        unitID: Data,
        unitName: Data = Data()
    ) {
        self.cfgLTKID = cfgLTKID
        self.ltkID = ltkID
        self.ltk = ltk
        self.permission = permission
        self.ctrID = ctrID
        self.unitID = unitID
        self.unitName = Data(unitName.prefix(16))
    }

    public var canRead: Bool { permission & GBStackConstants.aclPermissionRead != 0 }
    public var canControl: Bool { permission & GBStackConstants.aclPermissionControl != 0 }
    /// Configuration / management (ALL) permission.
    public var canConfigure: Bool { permission == GBStackConstants.aclPermissionAll }

    public var unitNameString: String {
        let bytes = [UInt8](unitName.prefix(16))
        let trimmed = bytes.prefix { $0 != 0 }
        return String(bytes: trimmed, encoding: .utf8) ?? ""
    }

    /// UnitName padded/truncated to the fixed 16-byte wire field.
    public var unitNameFixed16: Data {
        var data = Data(unitName.prefix(16))
        if data.count < 16 {
            data.append(Data(repeating: 0, count: 16 - data.count))
        }
        return data
    }
}

/// Persistence hook for ACL records.
public protocol GBACLStorage: AnyObject {
    func load() -> [GBACLRecord]
    func save(_ records: [GBACLRecord]) -> Bool
}

public final class GBInMemoryACLStorage: GBACLStorage {
    private var records: [GBACLRecord]
    public init(records: [GBACLRecord] = []) {
        self.records = records
    }
    public func load() -> [GBACLRecord] { records }
    public func save(_ records: [GBACLRecord]) -> Bool {
        self.records = records
        return true
    }
}

/// Persists ACL records as JSON in UserDefaults.
public final class GBUserDefaultsACLStorage: GBACLStorage {
    private let defaults: UserDefaults
    private let key: String

    public init(defaults: UserDefaults = .standard, key: String = "io.openxiot.gb.simulator.acl") {
        self.defaults = defaults
        self.key = key
    }

    public func load() -> [GBACLRecord] {
        guard let data = defaults.data(forKey: key) else { return [] }
        return (try? JSONDecoder().decode([GBACLRecord].self, from: data)) ?? []
    }

    public func save(_ records: [GBACLRecord]) -> Bool {
        guard let data = try? JSONEncoder().encode(records) else { return false }
        defaults.set(data, forKey: key)
        return true
    }
}
