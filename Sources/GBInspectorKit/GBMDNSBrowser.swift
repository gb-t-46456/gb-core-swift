import Foundation
import dnssd

/// A GB device discovered through DNS-SD (`_ISp._udp` unassociated or
/// `_ISo._udp` associated).
public struct GBDiscoveredService: Identifiable, Equatable, Sendable {
    public var serviceType: String
    public var name: String
    public var domain: String
    public var hostName: String?
    public var port: UInt16?
    public var addresses: [String]
    public var txt: [String: String]
    public var resolved: Bool
    public var resolveError: String?
    public var lastSeen: Date

    public init(
        serviceType: String,
        name: String,
        domain: String = "local.",
        hostName: String? = nil,
        port: UInt16? = nil,
        addresses: [String] = [],
        txt: [String: String] = [:],
        resolved: Bool = false,
        resolveError: String? = nil,
        lastSeen: Date = Date()
    ) {
        self.serviceType = serviceType
        self.name = name
        self.domain = domain
        self.hostName = hostName
        self.port = port
        self.addresses = addresses
        self.txt = txt
        self.resolved = resolved
        self.resolveError = resolveError
        self.lastSeen = lastSeen
    }

    public var id: String { "\(serviceType)|\(name)" }
    public var isAssociated: Bool { serviceType.hasPrefix("_ISo") }
    public var deviceIDHex: String { txt["DeviceID"]?.uppercased() ?? name.uppercased() }
    public var modelIDHex: String? { txt["ModelID"] }
    public var capabilityValue: UInt16? { txt["Capability"].flatMap { UInt16($0) } }
    public var productInfoQueryID: String? { txt["ProductInfoQueryID"] }
    public var heartbeatPeriod: UInt32? { txt["HeartbeatPeriod"].flatMap { UInt32($0) } }
    public var versionText: String? { txt["Version"] }

    /// Preferred connection host: IPv4 literal first, then any resolved
    /// address, then the mDNS host target.
    public var preferredHost: String? {
        if let ipv4 = addresses.first(where: { !$0.contains(":") }) {
            return ipv4
        }
        if let first = addresses.first {
            return first
        }
        return hostName
    }

    public var addressText: String {
        if addresses.isEmpty {
            return hostName ?? "…"
        }
        return addresses.joined(separator: ", ")
    }

    public var txtText: String {
        txt.keys.sorted().map { "\($0)=\(txt[$0] ?? "")" }.joined(separator: " ")
    }
}

/// DNS-SD browser for GB smart-home devices. Uses `DNSServiceBrowse` /
/// `DNSServiceResolve` with a private serial queue and resolves host addresses
/// through `getaddrinfo` so the UDP transport can connect by literal IP.
public final class GBMDNSBrowser {
    public var onUpdate: ((GBDiscoveredService) -> Void)?
    public var onRemove: ((String) -> Void)?
    public var onLog: ((InspectorLogEntry) -> Void)?

    private let queue: DispatchQueue
    private let queueKey = DispatchSpecificKey<UInt8>()
    private var browseRefs: [String: BrowseBox] = [:]
    private var resolveRefs: [String: ResolveEntry] = [:]
    private var services: [String: GBDiscoveredService] = [:]
    private var running = false

    public static let serviceTypes = ["_ISp._udp", "_ISo._udp"]

    public init(queue: DispatchQueue? = nil) {
        self.queue = queue ?? DispatchQueue(label: "io.openxiot.gb.inspector.mdns")
        self.queue.setSpecific(key: queueKey, value: 1)
    }

    deinit {
        stop()
    }

    public var isRunning: Bool {
        performOnQueue { running }
    }

    public var currentServices: [GBDiscoveredService] {
        performOnQueue {
            services.values.sorted {
                if $0.serviceType != $1.serviceType { return $0.serviceType < $1.serviceType }
                return $0.name < $1.name
            }
        }
    }

    // MARK: Lifecycle

    public func start() {
        performOnQueue {
            guard !running else { return }
            running = true
            log(.info, "Starting DNS-SD browse", Self.serviceTypes.joined(separator: ", "))
            for type in Self.serviceTypes {
                startBrowse(type: type)
            }
        }
    }

    public func stop() {
        performOnQueue {
            guard running || !browseRefs.isEmpty || !resolveRefs.isEmpty else { return }
            running = false
            for (_, box) in browseRefs {
                if let ref = box.ref {
                    DNSServiceRefDeallocate(ref)
                    box.ref = nil
                }
                box.retained?.release()
                box.retained = nil
            }
            browseRefs.removeAll()
            for (_, entry) in resolveRefs {
                if let ref = entry.box.ref {
                    DNSServiceRefDeallocate(ref)
                    entry.box.ref = nil
                }
                entry.box.retained?.release()
                entry.box.retained = nil
            }
            resolveRefs.removeAll()
            services.removeAll()
            log(.info, "DNS-SD browse stopped")
        }
    }

    // MARK: Browse / resolve

    private func startBrowse(type: String) {
        let box = BrowseBox(browser: self, serviceType: type)
        box.retained = Unmanaged.passRetained(box)
        var ref: DNSServiceRef?
        let error: DNSServiceErrorType = type.withCString { cType in
            "local.".withCString { cDomain in
                DNSServiceBrowse(&ref, 0, 0, cType, cDomain, gbInspectorBrowseCallback, box.retained?.toOpaque())
            }
        }
        guard error == kDNSServiceErr_NoError, let ref else {
            log(.error, "DNSServiceBrowse failed", "\(type): DNSServiceErrorType=\(error)")
            box.retained?.release()
            box.retained = nil
            return
        }
        box.ref = ref
        _ = DNSServiceSetDispatchQueue(ref, queue)
        browseRefs[type] = box
        log(.debug, "Browse started", type)
    }

    fileprivate func handleBrowse(
        serviceType: String,
        flags: DNSServiceFlags,
        errorCode: DNSServiceErrorType,
        name: String?,
        regtype: String?,
        domain: String?
    ) {
        if errorCode != kDNSServiceErr_NoError {
            log(.warning, "Browse callback error", "\(serviceType): DNSServiceErrorType=\(errorCode)")
            return
        }
        guard let name, !name.isEmpty else { return }
        let isAdd = flags & DNSServiceFlags(kDNSServiceFlagsAdd) != 0
        let resolvedDomain = domain ?? "local."
        if isAdd {
            log(.info, "Discovered \(serviceType)", "name=\(name) domain=\(resolvedDomain) regtype=\(regtype ?? serviceType)")
            startResolve(serviceType: serviceType, name: name, domain: resolvedDomain)
        } else {
            log(.info, "Service removed", "\(serviceType) \(name)")
            removeService(key: "\(serviceType)|\(name)")
        }
    }

    private func startResolve(serviceType: String, name: String, domain: String) {
        let key = "\(serviceType)|\(name)"
        if resolveRefs[key] != nil {
            return
        }
        var placeholder = services[key] ?? GBDiscoveredService(serviceType: serviceType, name: name, domain: domain)
        placeholder.lastSeen = Date()
        services[key] = placeholder
        onUpdate?(placeholder)

        let box = ResolveBox(browser: self, key: key, serviceType: serviceType, name: name, domain: domain)
        box.retained = Unmanaged.passRetained(box)
        var ref: DNSServiceRef?
        let error: DNSServiceErrorType = name.withCString { cName in
            serviceType.withCString { cType in
                domain.withCString { cDomain in
                    DNSServiceResolve(&ref, 0, 0, cName, cType, cDomain, gbInspectorResolveCallback, box.retained?.toOpaque())
                }
            }
        }
        guard error == kDNSServiceErr_NoError, let ref else {
            log(.error, "DNSServiceResolve failed", "\(name): DNSServiceErrorType=\(error)")
            box.retained?.release()
            box.retained = nil
            updateService(key: key) { service in
                service.resolveError = "DNSServiceResolve failed (\(error))"
                service.resolved = false
            }
            return
        }
        box.ref = ref
        _ = DNSServiceSetDispatchQueue(ref, queue)
        resolveRefs[key] = ResolveEntry(box: box)
        log(.debug, "Resolve started", "\(serviceType) \(name)")
    }

    fileprivate func handleResolve(
        key: String,
        errorCode: DNSServiceErrorType,
        hostTarget: String?,
        port: UInt16,
        txtData: Data
    ) {
        if errorCode != kDNSServiceErr_NoError {
            log(.warning, "Resolve callback error", "\(key): DNSServiceErrorType=\(errorCode)")
            updateService(key: key) { service in
                service.resolveError = "DNSServiceErrorType=\(errorCode)"
                service.resolved = false
                service.lastSeen = Date()
            }
            return
        }
        let host = hostTarget?.trimmingCharacters(in: CharacterSet(charactersIn: "."))
        let txt = Self.parseTXT(txtData)
        let portValue = UInt16(bigEndian: port)
        var addresses: [String] = []
        if let host, !host.isEmpty {
            addresses = Self.resolveAddresses(host: host)
        }
        let detail = "host=\(host ?? "-") port=\(portValue) addresses=\(addresses.joined(separator: ",")) txt=\(txt.keys.sorted().map { "\($0)=\(txt[$0] ?? "")" }.joined(separator: " "))"
        log(.info, "Resolved service", "\(key) \(detail)")
        updateService(key: key) { service in
            service.hostName = host
            service.port = portValue
            service.addresses = addresses
            service.txt = txt
            service.resolved = true
            service.resolveError = nil
            service.lastSeen = Date()
        }
    }

    private func updateService(key: String, _ mutate: (inout GBDiscoveredService) -> Void) {
        guard var service = services[key] else { return }
        mutate(&service)
        services[key] = service
        onUpdate?(service)
    }

    private func removeService(key: String) {
        guard services.removeValue(forKey: key) != nil else { return }
        if let entry = resolveRefs.removeValue(forKey: key) {
            if let ref = entry.box.ref {
                DNSServiceRefDeallocate(ref)
                entry.box.ref = nil
            }
            entry.box.retained?.release()
            entry.box.retained = nil
        }
        onRemove?(key)
    }

    // MARK: Parsing helpers

    /// Parses RFC 6763 TXT record data: a sequence of length-prefixed
    /// `key=value` strings.
    public static func parseTXT(_ data: Data) -> [String: String] {
        var result: [String: String] = [:]
        var offset = 0
        let bytes = [UInt8](data)
        while offset < bytes.count {
            let length = Int(bytes[offset])
            offset += 1
            guard length > 0, offset + length <= bytes.count else { break }
            let slice = Data(bytes[offset..<(offset + length)])
            offset += length
            guard let text = String(data: slice, encoding: .utf8), !text.isEmpty else { continue }
            if let eq = text.firstIndex(of: "=") {
                let key = String(text[text.startIndex..<eq])
                let value = String(text[text.index(after: eq)...])
                result[key] = value
            } else {
                result[text] = ""
            }
        }
        return result
    }

    /// Resolves a mDNS host target into numeric addresses, IPv4 first.
    public static func resolveAddresses(host: String) -> [String] {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_DGRAM
        var result: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, nil, &hints, &result)
        guard status == 0, let first = result else { return [] }
        defer { freeaddrinfo(first) }
        var ipv4: [String] = []
        var ipv6: [String] = []
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        while let info = cursor {
            var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let sockaddrLength: socklen_t
            switch info.pointee.ai_family {
            case AF_INET: sockaddrLength = socklen_t(MemoryLayout<sockaddr_in>.size)
            case AF_INET6: sockaddrLength = socklen_t(MemoryLayout<sockaddr_in6>.size)
            default:
                cursor = info.pointee.ai_next
                continue
            }
            let nameStatus = getnameinfo(
                info.pointee.ai_addr,
                sockaddrLength,
                &hostBuffer,
                socklen_t(hostBuffer.count),
                nil,
                0,
                NI_NUMERICHOST
            )
            if nameStatus == 0 {
                let address = String(cString: hostBuffer)
                if info.pointee.ai_family == AF_INET {
                    if !ipv4.contains(address) { ipv4.append(address) }
                } else {
                    if !ipv6.contains(address) { ipv6.append(address) }
                }
            }
            cursor = info.pointee.ai_next
        }
        return ipv4 + ipv6
    }

    // MARK: Queue / logging

    private func performOnQueue<T>(_ body: () -> T) -> T {
        if DispatchQueue.getSpecific(key: queueKey) != nil {
            return body()
        }
        return queue.sync(execute: body)
    }

    private func log(_ level: InspectorLogLevel, _ title: String, _ detail: String = "", hex: Data? = nil) {
        let entry = InspectorLogEntry(
            level: level,
            category: .mdns,
            title: title,
            detail: detail,
            direction: .local,
            hex: hex.map { InspectorHex.encode($0) }
        )
        onLog?(entry)
    }
}

// MARK: - Callback context boxes

private final class BrowseBox {
    weak var browser: GBMDNSBrowser?
    let serviceType: String
    var ref: DNSServiceRef?
    var retained: Unmanaged<BrowseBox>?

    init(browser: GBMDNSBrowser, serviceType: String) {
        self.browser = browser
        self.serviceType = serviceType
    }
}

private final class ResolveBox {
    weak var browser: GBMDNSBrowser?
    let key: String
    let serviceType: String
    let name: String
    let domain: String
    var ref: DNSServiceRef?
    var retained: Unmanaged<ResolveBox>?

    init(browser: GBMDNSBrowser, key: String, serviceType: String, name: String, domain: String) {
        self.browser = browser
        self.key = key
        self.serviceType = serviceType
        self.name = name
        self.domain = domain
    }
}

private struct ResolveEntry {
    let box: ResolveBox
}

private func gbInspectorBrowseCallback(
    _ sdRef: DNSServiceRef?,
    _ flags: DNSServiceFlags,
    _ interfaceIndex: UInt32,
    _ errorCode: DNSServiceErrorType,
    _ serviceName: UnsafePointer<CChar>?,
    _ regtype: UnsafePointer<CChar>?,
    _ replyDomain: UnsafePointer<CChar>?,
    _ context: UnsafeMutableRawPointer?
) {
    guard let context else { return }
    let box = Unmanaged<BrowseBox>.fromOpaque(context).takeUnretainedValue()
    guard let browser = box.browser else { return }
    browser.handleBrowse(
        serviceType: box.serviceType,
        flags: flags,
        errorCode: errorCode,
        name: serviceName.map { String(cString: $0) },
        regtype: regtype.map { String(cString: $0) },
        domain: replyDomain.map { String(cString: $0) }
    )
}

private func gbInspectorResolveCallback(
    _ sdRef: DNSServiceRef?,
    _ flags: DNSServiceFlags,
    _ interfaceIndex: UInt32,
    _ errorCode: DNSServiceErrorType,
    _ fullname: UnsafePointer<CChar>?,
    _ hosttarget: UnsafePointer<CChar>?,
    _ port: UInt16,
    _ txtLen: UInt16,
    _ txtRecord: UnsafePointer<UInt8>?,
    _ context: UnsafeMutableRawPointer?
) {
    guard let context else { return }
    let box = Unmanaged<ResolveBox>.fromOpaque(context).takeUnretainedValue()
    guard let browser = box.browser else { return }
    let txtData: Data
    if let txtRecord, txtLen > 0 {
        txtData = Data(bytes: txtRecord, count: Int(txtLen))
    } else {
        txtData = Data()
    }
    browser.handleResolve(
        key: box.key,
        errorCode: errorCode,
        hostTarget: hosttarget.map { String(cString: $0) },
        port: port,
        txtData: txtData
    )
}
