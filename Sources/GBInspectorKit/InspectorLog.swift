import Foundation

/// Severity used by the inspector's protocol and UI log.
public enum InspectorLogLevel: String, CaseIterable, Sendable, Codable {
    case debug
    case info
    case warning
    case error
}

/// Functional area that produced a log entry.
public enum InspectorLogCategory: String, CaseIterable, Sendable, Codable {
    case system
    case mdns
    case transport
    case session
    case association
    case crypto
    case productInfo
    case model
    case business
    case acl
    case ui
}

/// Direction of a protocol entry relative to the inspector.
public enum InspectorLogDirection: String, Sendable, Codable {
    case tx
    case rx
    case local
}

/// One detailed debug log entry. `detail` carries the human-readable summary;
/// `hex` carries the raw bytes of the layer the entry describes (for example
/// the whole UDP datagram, the decrypted session payload, or a secret seed).
public struct InspectorLogEntry: Identifiable, Equatable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let level: InspectorLogLevel
    public let category: InspectorLogCategory
    public let title: String
    public let detail: String
    public let direction: InspectorLogDirection
    public let opcode: UInt8?
    public let peer: String?
    public let hex: String?

    public init(
        timestamp: Date = Date(),
        level: InspectorLogLevel,
        category: InspectorLogCategory,
        title: String,
        detail: String = "",
        direction: InspectorLogDirection = .local,
        opcode: UInt8? = nil,
        peer: String? = nil,
        hex: String? = nil
    ) {
        self.id = UUID()
        self.timestamp = timestamp
        self.level = level
        self.category = category
        self.title = title
        self.detail = detail
        self.direction = direction
        self.opcode = opcode
        self.peer = peer
        self.hex = hex
    }

    /// Single-line representation used by Copy / Export.
    public var plainText: String {
        let formatter = InspectorLogEntry.exportFormatter
        let time = formatter.string(from: timestamp)
        let dir = direction == .local ? "-" : direction.rawValue.uppercased()
        var line = "\(time) \(level.rawValue.uppercased()) [\(category.rawValue)] \(dir) \(title)"
        if let opcode {
            line += " (\(GBProtocolNames.opcode(opcode)))"
        }
        if !detail.isEmpty {
            line += " — \(detail)"
        }
        if let hex, !hex.isEmpty {
            line += "\n    HEX: \(hex)"
        }
        return line
    }

    private static let exportFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "HH:mm:ss.SSS"
        return formatter
    }()
}

/// Small helper that routes log entries from the protocol engine without
/// requiring every component to know about the UI.
public final class InspectorLogger {
    public var onEntry: ((InspectorLogEntry) -> Void)?
    private let lock = NSLock()
    private var buffer: [InspectorLogEntry] = []
    private let maxBuffered: Int

    public init(maxBuffered: Int = 20_000) {
        self.maxBuffered = maxBuffered
    }

    public func log(
        _ level: InspectorLogLevel,
        _ category: InspectorLogCategory,
        _ title: String,
        _ detail: String = "",
        direction: InspectorLogDirection = .local,
        opcode: UInt8? = nil,
        peer: String? = nil,
        hex: Data? = nil
    ) {
        let entry = InspectorLogEntry(
            level: level,
            category: category,
            title: title,
            detail: detail,
            direction: direction,
            opcode: opcode,
            peer: peer,
            hex: hex.map { InspectorHex.encode($0) }
        )
        lock.lock()
        buffer.append(entry)
        if buffer.count > maxBuffered {
            buffer.removeFirst(buffer.count - maxBuffered)
        }
        let callback = onEntry
        lock.unlock()
        callback?(entry)
    }

    public func entries() -> [InspectorLogEntry] {
        lock.lock()
        defer { lock.unlock() }
        return buffer
    }

    public func clear() {
        lock.lock()
        buffer.removeAll()
        lock.unlock()
    }
}

public enum InspectorHex {
    /// Lowercase contiguous hex, matching `Data.hexString` from GBCodec.
    public static func encode(_ data: Data) -> String {
        data.hexString
    }

    /// Uppercase spaced hex for dense byte dumps in log details.
    public static func dump(_ data: Data, limit: Int = 64) -> String {
        let prefix = data.prefix(limit)
        let text = prefix.map { String(format: "%02X", $0) }.joined(separator: " ")
        if data.count > limit {
            return "\(text) … (+\(data.count - limit) B)"
        }
        return text
    }

    public static func parse(_ text: String) -> Data? {
        let compact = text.filter { !$0.isWhitespace }
        guard compact.count % 2 == 0 else { return nil }
        return Data(hex: compact)
    }
}
