import Foundation
import GBCodec
import GBTransport

/// Log severity for the simulator event log.
public enum GBStackLogLevel: String, Sendable, Equatable {
    case debug
    case info
    case warning
    case error
}

/// One line in the simulator protocol log.
public struct GBStackLogEntry: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let level: GBStackLogLevel
    public let category: String
    public let title: String
    public let detail: String
    public let peer: String?

    public init(
        timestamp: Date = Date(),
        level: GBStackLogLevel,
        category: String,
        title: String,
        detail: String = "",
        peer: String? = nil
    ) {
        self.id = UUID()
        self.timestamp = timestamp
        self.level = level
        self.category = category
        self.title = title
        self.detail = detail
        self.peer = peer
    }
}

/// Lifecycle state of a device server.
public enum GBDeviceServerState: Equatable, Sendable {
    case stopped
    case starting
    case running(port: UInt16)
    case failed(String)
}

/// Immutable snapshot used by the UI to render device state.
public struct GBDeviceSnapshot: Equatable, Sendable {
    public var state: GBDeviceServerState = .stopped
    public var name: String = ""
    public var didHex: String = ""
    public var windowOpen: Bool = false
    public var windowDeadline: Date?
    public var failedAttempts: Int = 0
    public var maxFailedAttempts: Int = 20
    public var aclCount: Int = 0
    public var sessionCount: Int = 0
    public var associationPhase: String?
    public var timeSynced: Bool = false
    public var currentUTC: UInt32?
    public var isAdvertisingUnassociated: Bool = false
    public var isAdvertisingAssociated: Bool = false
    public var localPort: UInt16?

    public init() {}
}
