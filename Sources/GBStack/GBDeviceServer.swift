import Foundation
import GBCodec
import GBCrypto
import GBModel
import GBTransport

/// Outgoing DID flag context for unicast replies/reports.
struct OutgoingDIDContext: Equatable {
    var hasSrcDID: Bool = false
    var hasDstDID: Bool = false
    var dstDID: Data?
}

/// Per-peer transport context.
final class PeerContext {
    let peer: GBPeer
    let transport: GBReliableTransport
    var modelTransfer: ModelTransfer?

    init(peer: GBPeer, transport: GBReliableTransport) {
        self.peer = peer
        self.transport = transport
    }
}

/// One local-model transfer (8.4.2 continuation state).
struct ModelTransfer {
    let jobID: UInt32
    let data: Data
    let sha256: Data
    var sentStarts: Set<Int>
}

/// Half-open session negotiation (M1/M2 sent, waiting for M3).
struct PendingSession {
    let peer: GBPeer
    let ltkID: Data
    let cfgLTKID: Data
    let permission: UInt8
    let unitID: Data
    let unitName: Data
    let cPubKey: Data
    let cPubKeyHMAC: Data
    let tk: Data
    let sk: Data
    let localSessionID: UInt16
    let expiresAt: TimeInterval
    let cachedResponse: Data
}

/// Active encrypted session.
final class SessionState {
    let localSessionID: UInt16
    let peerSessionID: UInt16
    let peer: GBPeer
    var ltkID: Data
    let permission: UInt8
    let unitID: Data
    let unitName: Data
    let createdAt: TimeInterval
    var cipher: GBSessionCipher
    var lastActivity: TimeInterval
    var txMsgID: UInt32 = 1
    var rxMsgID: UInt32 = 0
    var didContext = OutgoingDIDContext()
    var closed = false

    init(
        localSessionID: UInt16,
        peerSessionID: UInt16,
        peer: GBPeer,
        ltkID: Data,
        permission: UInt8,
        unitID: Data,
        unitName: Data,
        createdAt: TimeInterval,
        cipher: GBSessionCipher
    ) {
        self.localSessionID = localSessionID
        self.peerSessionID = peerSessionID
        self.peer = peer
        self.ltkID = ltkID
        self.permission = permission
        self.unitID = unitID
        self.unitName = unitName
        self.createdAt = createdAt
        self.cipher = cipher
        self.lastActivity = createdAt
    }

    var canRead: Bool { permission & GBStackConstants.aclPermissionRead != 0 }
    var canControl: Bool { permission & GBStackConstants.aclPermissionControl != 0 }
    var canConfigure: Bool { permission == GBStackConstants.aclPermissionAll }

    func wipe() {
        closed = true
        cipher = GBSessionCipher(
            sessionKey: Data(repeating: 0, count: 16),
            localSessionID: localSessionID,
            peerSessionID: peerSessionID,
            localDirection: 1
        )
    }
}

/// Configuration association state machine.
struct PendingAssociation {
    enum Phase: String {
        case awaitingPake1 = "等待 Pake1"
        case awaitingPake3 = "等待 Pake3"
        case attested = "PAKE 完成，等待认证/配置下发"
    }

    let peer: GBPeer
    let requestPayload: Data
    let responsePayload: Data
    let initRandom: Data
    let respRandom: Data
    let passcodeSource: UInt8
    let hasParams: UInt8
    let salt: Data
    let iterations: Int
    let verifier: GBPAKE.Verifier
    let context: Data
    var replyDID: OutgoingDIDContext = OutgoingDIDContext()

    var phase: Phase = .awaitingPake1
    var pake2Sent: Bool = false
    var round2: GBPAKE.ResponderRound2?
    var i2rKey: Data?
    var r2iKey: Data?
    var attestationChallenge: Data?
    var pakeCompleted: Bool = false
    var attestUsed: Bool = false
    var provisionUsed: Bool = false
    var lastAttestRequest: Data?
    var lastAttestResponse: Data?
    var lastProvisionRequest: Data?
    var lastProvisionResponse: Data?
    let createdAt: TimeInterval
    var pakeDeadline: TimeInterval
}

/// Cached association-phase response for identical retransmissions.
struct CachedAssociationResponse {
    let peer: GBPeer
    let request: Data
    let response: Data
    var expiresAt: TimeInterval
}

/// Incoming request context for building responses.
struct IncomingContext {
    let peer: GBPeer
    let session: SessionState?
    let replyDID: OutgoingDIDContext
    let encrypted: Bool
}

/// LAN GB device server: transport + security session + association + ACL +
/// product info/model query + business interaction.
public final class GBDeviceServer {
    public var configuration: GBDeviceConfiguration
    public let runtime: GBDeviceInstance
    /// Raw GBModelEncoder bytes served by local model query.
    public let modelData: Data
    public let aclStorage: GBACLStorage

    // Callbacks
    public var onLog: ((GBStackLogEntry) -> Void)?
    public var onStateChanged: ((GBDeviceSnapshot) -> Void)?
    /// NetConfigReq (0x4F) handler, invoked on the server queue for an
    /// encrypted BLE/SLE session. Return a `GBNetConfigRetCode` raw value;
    /// report the eventual Wi-Fi result later with `reportNetConfigResult`.
    var netConfigHandler: ((GBNetConfigRequest, GBPeer) -> UInt8)?

    // Queues / environment
    let queue: DispatchQueue
    private let queueKey = DispatchSpecificKey<UInt8>()
    let callbackQueue: DispatchQueue?
    let clock: () -> TimeInterval
    let randomBytes: (Int) -> Data
    let transportConfiguration: GBReliableTransport.Configuration
    let sendDatagramOverride: ((Data, GBPeer) -> Void)?
    let enableMDNS: Bool

    // Transport / advertising
    var udpTransport: GBUDPTransport?
    var advertiser: GBMDNSAdvertiser?
    var timer: DispatchSourceTimer?
    var state: GBDeviceServerState = .stopped
    var localPort: UInt16?
    var advertisedKind: AdvertisementKind?
    var advertisedPort: UInt16 = 0

    enum AdvertisementKind {
        case unassociated
        case associated
    }

    // Protocol state
    var peers: [GBPeer: PeerContext] = [:]
    var sessions: [UInt16: SessionState] = [:]
    var pendingSession: PendingSession?
    var pendingAssociation: PendingAssociation?
    var cachedAttestResponse: CachedAssociationResponse?
    var cachedProvisionResponse: CachedAssociationResponse?
    var aclRecords: [GBACLRecord] = []

    // Association window / clock
    var windowOpen: Bool = false
    var windowDeadline: TimeInterval?
    var failedAttempts: Int = 0
    var timeSynced: Bool = false
    var syncedUTC: UInt32 = 0
    var syncUptime: TimeInterval = 0

    // Logs
    var logs: [GBStackLogEntry] = []
    let maxLogEntries = 2000

    // MARK: - Init

    public init(
        configuration: GBDeviceConfiguration,
        runtime: GBDeviceInstance,
        modelData: Data = Data(),
        aclStorage: GBACLStorage = GBInMemoryACLStorage(),
        transportConfiguration: GBReliableTransport.Configuration = GBReliableTransport.Configuration(),
        clock: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
        randomBytes: @escaping (Int) -> Data = { GBCrypto.randomBytes($0) },
        sendDatagram: ((Data, GBPeer) -> Void)? = nil,
        enableMDNS: Bool = true,
        queue: DispatchQueue? = nil,
        callbackQueue: DispatchQueue? = nil
    ) {
        self.configuration = configuration
        self.runtime = runtime
        self.modelData = modelData
        self.aclStorage = aclStorage
        self.transportConfiguration = transportConfiguration
        self.clock = clock
        self.randomBytes = randomBytes
        self.sendDatagramOverride = sendDatagram
        self.enableMDNS = enableMDNS
        self.queue = queue ?? DispatchQueue(label: "io.openxiot.gb.server")
        self.callbackQueue = callbackQueue
        self.queue.setSpecific(key: queueKey, value: 1)

        let loaded = aclStorage.load()
        self.aclRecords = loaded
        if loaded.isEmpty && configuration.associationWindowInitiallyOpen {
            self.windowOpen = true
            self.windowDeadline = clock() + configuration.associationWindowDuration
        } else {
            self.windowOpen = false
            self.windowDeadline = nil
        }
    }

    public convenience init(
        configuration: GBDeviceConfiguration,
        template: GBDeviceTemplate,
        actionHandlers: [UInt16: ([UInt8: GBValue]) throws -> [UInt8: GBValue]] = [:],
        aclStorage: GBACLStorage = GBInMemoryACLStorage(),
        transportConfiguration: GBReliableTransport.Configuration = GBReliableTransport.Configuration(),
        clock: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
        randomBytes: @escaping (Int) -> Data = { GBCrypto.randomBytes($0) },
        sendDatagram: ((Data, GBPeer) -> Void)? = nil,
        enableMDNS: Bool = true,
        queue: DispatchQueue? = nil,
        callbackQueue: DispatchQueue? = nil
    ) {
        let runtime = GBDeviceInstance(template: template, actionHandlers: actionHandlers)
        let modelData = (try? GBModelEncoder.encode(template: template, modelID: configuration.modelID)) ?? Data()
        self.init(
            configuration: configuration,
            runtime: runtime,
            modelData: modelData,
            aclStorage: aclStorage,
            transportConfiguration: transportConfiguration,
            clock: clock,
            randomBytes: randomBytes,
            sendDatagram: sendDatagram,
            enableMDNS: enableMDNS,
            queue: queue,
            callbackQueue: callbackQueue
        )
    }

    public convenience init(
        configuration: GBDeviceConfiguration,
        product: GBProductDefinition,
        actionHandlers: [UInt16: ([UInt8: GBValue]) throws -> [UInt8: GBValue]] = [:],
        aclStorage: GBACLStorage = GBInMemoryACLStorage(),
        transportConfiguration: GBReliableTransport.Configuration = GBReliableTransport.Configuration(),
        clock: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
        randomBytes: @escaping (Int) -> Data = { GBCrypto.randomBytes($0) },
        sendDatagram: ((Data, GBPeer) -> Void)? = nil,
        enableMDNS: Bool = true,
        queue: DispatchQueue? = nil,
        callbackQueue: DispatchQueue? = nil
    ) {
        let runtime = GBDeviceInstance(product: product, actionHandlers: actionHandlers)
        let modelData = (try? GBModelEncoder.encode(product: product, modelID: configuration.modelID)) ?? Data()
        self.init(
            configuration: configuration,
            runtime: runtime,
            modelData: modelData,
            aclStorage: aclStorage,
            transportConfiguration: transportConfiguration,
            clock: clock,
            randomBytes: randomBytes,
            sendDatagram: sendDatagram,
            enableMDNS: enableMDNS,
            queue: queue,
            callbackQueue: callbackQueue
        )
    }

    public convenience init(
        configuration: GBDeviceConfiguration,
        aclStorage: GBACLStorage = GBInMemoryACLStorage(),
        transportConfiguration: GBReliableTransport.Configuration = GBReliableTransport.Configuration(),
        clock: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
        randomBytes: @escaping (Int) -> Data = { GBCrypto.randomBytes($0) },
        sendDatagram: ((Data, GBPeer) -> Void)? = nil,
        enableMDNS: Bool = true,
        queue: DispatchQueue? = nil,
        callbackQueue: DispatchQueue? = nil
    ) {
        let runtime = GBDeviceInstance(
            type: configuration.typeURN ?? "urn:gb-t-46456:device:simulator:00000000",
            description: LocalizedText(enUS: configuration.name),
            services: []
        )
        self.init(
            configuration: configuration,
            runtime: runtime,
            modelData: Data(),
            aclStorage: aclStorage,
            transportConfiguration: transportConfiguration,
            clock: clock,
            randomBytes: randomBytes,
            sendDatagram: sendDatagram,
            enableMDNS: enableMDNS,
            queue: queue,
            callbackQueue: callbackQueue
        )
    }

    deinit {
        timer?.cancel()
        advertiser?.stopAll()
    }

    // MARK: - Queue helpers

    func performOnQueue<T>(_ body: () -> T) -> T {
        if DispatchQueue.getSpecific(key: queueKey) != nil {
            return body()
        }
        return queue.sync(execute: body)
    }

    func withQueue<T>(_ body: () throws -> T) rethrows -> T {
        if DispatchQueue.getSpecific(key: queueKey) != nil {
            return try body()
        }
        return try queue.sync(execute: body)
    }

    // MARK: - Logging / snapshot

    func log(_ level: GBStackLogLevel, _ category: String, _ title: String, _ detail: String = "", peer: GBPeer? = nil) {
        let entry = GBStackLogEntry(
            timestamp: Date(),
            level: level,
            category: category,
            title: title,
            detail: detail,
            peer: peer?.description
        )
        logs.append(entry)
        if logs.count > maxLogEntries {
            logs.removeFirst(logs.count - maxLogEntries)
        }
        guard let onLog else { return }
        if let callbackQueue {
            callbackQueue.async { onLog(entry) }
        } else {
            onLog(entry)
        }
    }

    public func logEntries() -> [GBStackLogEntry] {
        performOnQueue { logs }
    }

    func makeSnapshot() -> GBDeviceSnapshot {
        var snap = GBDeviceSnapshot()
        snap.state = state
        snap.name = configuration.name
        snap.didHex = configuration.did.hexString
        snap.windowOpen = windowOpen
        if let windowDeadline {
            snap.windowDeadline = Date(timeIntervalSinceNow: windowDeadline - clock())
        }
        snap.failedAttempts = failedAttempts
        snap.maxFailedAttempts = configuration.effectiveMaxFailedAttempts
        snap.aclCount = aclRecords.count
        snap.sessionCount = sessions.count
        snap.associationPhase = pendingAssociation?.phase.rawValue
        snap.timeSynced = timeSynced
        snap.currentUTC = currentUTC(at: clock())
        snap.isAdvertisingUnassociated = advertisedKind == .unassociated
        snap.isAdvertisingAssociated = advertisedKind == .associated
        snap.localPort = localPort
        return snap
    }

    func notifyStateChanged() {
        let snapshot = makeSnapshot()
        guard let onStateChanged else { return }
        if let callbackQueue {
            callbackQueue.async { onStateChanged(snapshot) }
        } else {
            onStateChanged(snapshot)
        }
    }

    public var snapshot: GBDeviceSnapshot {
        performOnQueue { makeSnapshot() }
    }

    // MARK: - Lifecycle

    public func start() throws {
        try withQueue {
            switch state {
            case .running, .starting:
                return
            default:
                break
            }
            log(.info, "服务", "正在启动设备服务", configuration.name)
            state = .starting
            if let sendDatagramOverride {
                _ = sendDatagramOverride
                localPort = configuration.port
                state = .running(port: configuration.port)
                startInternalAfterReady()
                return
            }
            let transport = GBUDPTransport(port: configuration.port, queue: queue)
            transport.onDatagram = { [weak self] data, peer in
                self?.handleDatagramInternal(data, from: peer)
            }
            transport.onStateChange = { [weak self] newState in
                self?.handleUDPState(newState)
            }
            udpTransport = transport
            do {
                try transport.start()
            } catch {
                state = .failed("\(error)")
                log(.error, "服务", "UDP 监听启动失败", "\(error)")
                notifyStateChanged()
                throw error
            }
        }
    }

    private func startInternalAfterReady() {
        if enableMDNS && advertiser == nil {
            let adv = GBMDNSAdvertiser(queue: queue)
            adv.onRegistrationError = { [weak self] name, code in
                self?.log(.warning, "mDNS", "mDNS 回调错误", "\(name): \(code)")
            }
            advertiser = adv
        }
        if aclRecords.isEmpty {
            if configuration.associationWindowInitiallyOpen {
                windowOpen = true
                failedAttempts = 0
                windowDeadline = clock() + configuration.associationWindowDuration
            }
        } else {
            windowOpen = false
            windowDeadline = nil
        }
        refreshAdvertisement()
        startTimer()
        log(.info, "服务", "设备服务已启动", "端口 \(localPort ?? configuration.port)")
        notifyStateChanged()
    }

    public func stop() {
        performOnQueue {
            timer?.cancel()
            timer = nil
            udpTransport?.stop()
            udpTransport = nil
            advertiser?.stopAll()
            advertiser = nil
            advertisedKind = nil
            advertisedPort = 0
            for session in sessions.values {
                session.wipe()
            }
            sessions.removeAll()
            pendingSession = nil
            pendingAssociation = nil
            peers.removeAll()
            localPort = nil
            if case .failed = state {
                // Keep failure state visible.
            } else {
                state = .stopped
            }
            log(.info, "服务", "设备服务已停止")
            notifyStateChanged()
        }
    }

    private func handleUDPState(_ newState: GBUDPTransport.State) {
        switch newState {
        case .idle:
            if case .stopped = state {} else if case .failed = state {} else {
                state = .stopped
            }
            notifyStateChanged()
        case .listening(let port):
            localPort = port
            state = .running(port: port)
            refreshAdvertisement()
            notifyStateChanged()
        case .failed(let message):
            state = .failed(message)
            log(.error, "服务", "UDP 监听失败", message)
            notifyStateChanged()
        }
    }

    private func startTimer() {
        guard timer == nil else { return }
        let source = DispatchSource.makeTimerSource(queue: queue)
        source.schedule(deadline: .now() + .milliseconds(10), repeating: .milliseconds(10), leeway: .milliseconds(2))
        source.setEventHandler { [weak self] in
            guard let self else { return }
            self.tickInternal(now: self.clock())
        }
        timer = source
        source.resume()
    }

    // MARK: - mDNS

    func refreshAdvertisement() {
        let portOptional = localPort ?? {
            if case .running(let p) = state { return p }
            return nil
        }()
        guard let port = portOptional, port > 0 else { return }
        let desired: AdvertisementKind?
        if !aclRecords.isEmpty {
            desired = .associated
        } else if windowOpen {
            desired = .unassociated
        } else {
            desired = nil
        }
        if desired == advertisedKind && advertisedPort == port {
            return
        }
        if let advertiser {
            advertiser.stop(name: configuration.did.hexString)
        }
        advertisedKind = nil
        advertisedPort = 0
        guard let desired, let advertiser else {
            notifyStateChanged()
            return
        }
        do {
            if desired == .associated {
                let ad = GBAssociatedAdvertisement(
                    deviceID: configuration.did,
                    capability: configuration.associatedCapability,
                    productInfoQueryID: configuration.productInfoQueryID,
                    modelID: configuration.modelID,
                    heartbeatPeriod: configuration.heartbeatPeriod,
                    port: port,
                    version: configuration.broadcastVersion
                )
                _ = try advertiser.advertiseAssociated(ad)
            } else {
                var capability = configuration.capability
                if !aclRecords.isEmpty {
                    capability |= GBDeviceCapability.notConfigurable
                }
                let ad = GBUnassociatedAdvertisement(
                    deviceID: configuration.did,
                    brandID: configuration.brandID,
                    categoryID: configuration.categoryID,
                    descriptionCode: configuration.descriptionCode,
                    capability: capability,
                    productInfoQueryID: configuration.productInfoQueryID,
                    extendData: configuration.extendData,
                    port: port,
                    version: configuration.broadcastVersion
                )
                _ = try advertiser.advertise(ad)
            }
            advertisedKind = desired
            advertisedPort = port
            log(.info, "mDNS", desired == .associated ? "发布 _ISo._udp 服务" : "发布 _ISp._udp 服务", "\(configuration.did.hexString):\(port)")
        } catch {
            log(.warning, "mDNS", "mDNS 发布失败", "\(error)")
        }
        notifyStateChanged()
    }

    // MARK: - Time sync

    func currentUTC(at now: TimeInterval) -> UInt32? {
        guard timeSynced else { return nil }
        let delta = now > syncUptime ? now - syncUptime : 0
        let elapsed = UInt32(min(Double(UInt32.max), delta.rounded(.down)))
        return syncedUTC &+ elapsed
    }

    /// Applies a monotonically-forward UTC time update.
    @discardableResult
    func syncUTC(_ utc: UInt32, at now: TimeInterval) -> Bool {
        if !timeSynced {
            timeSynced = true
            syncedUTC = utc
            syncUptime = now
            log(.info, "时间", "已同步 UTC 时间", "\(utc)")
            return true
        }
        let current = currentUTC(at: now) ?? 0
        if utc > current {
            syncedUTC = utc
            syncUptime = now
            log(.info, "时间", "UTC 时间向前同步", "\(current) -> \(utc)")
            return true
        }
        return false
    }

    // MARK: - Datagram / transport

    public func handleDatagram(_ data: Data, from peer: GBPeer) {
        performOnQueue {
            handleDatagramInternal(data, from: peer)
        }
    }

    func handleDatagramInternal(_ data: Data, from peer: GBPeer) {
        let frame: GBTransportFrame
        do {
            frame = try GBTransportFrame.decode(data)
        } catch {
            log(.debug, "传输", "丢弃无法解析的传输帧", "\(error)", peer: peer)
            return
        }
        let context = peerContext(for: peer)
        context.transport.receive(frame)
    }

    func sendDatagramInternal(_ data: Data, to peer: GBPeer) {
        if let sendDatagramOverride {
            sendDatagramOverride(data, peer)
        } else {
            udpTransport?.send(data, to: peer)
        }
    }

    func peerContext(for peer: GBPeer) -> PeerContext {
        if let existing = peers[peer] { return existing }
        let transport = GBReliableTransport(
            configuration: transportConfiguration,
            clock: clock,
            randomBytes: randomBytes
        ) { [weak self] data in
            self?.sendDatagramInternal(data, to: peer)
        }
        transport.onMessage = { [weak self] message in
            self?.handleSessionMessageInternal(message, from: peer)
        }
        transport.onEvent = { [weak self] event in
            self?.handleTransportEvent(event, peer: peer)
        }
        let context = PeerContext(peer: peer, transport: transport)
        peers[peer] = context
        return context
    }

    func handleTransportEvent(_ event: GBTransportEvent, peer: GBPeer) {
        switch event {
        case .syncCompleted:
            log(.info, "传输", "参数同步完成", "", peer: peer)
            notifyStateChanged()
        case .result(let code, let detail):
            log(code == .retryExceeded ? .warning : .debug, "传输", "传输通知 \(code)", detail, peer: peer)
        case .reassemblyTimedOut:
            log(.warning, "传输", "分片重组超时", "", peer: peer)
        }
    }

    /// Sends a message through the transport: reliable when synced, otherwise
    /// falls back to a single unreliable frame when it fits in MSS.
    @discardableResult
    func sendTransportMessage(_ message: Data, to peer: GBPeer, unreliableOnly: Bool = false) -> Bool {
        let context = peerContext(for: peer)
        let transport = context.transport
        let synced = transport.snapshot.isSynced
        if !unreliableOnly && synced {
            do {
                try transport.sendReliable(message)
                return true
            } catch {
                log(.error, "传输", "可靠发送失败", "\(error)", peer: peer)
                return false
            }
        }
        do {
            try transport.sendUnreliable(message)
            return true
        } catch {
            if !unreliableOnly && !synced {
                log(.warning, "传输", "传输未同步，无法发送消息", "长度 \(message.count): \(error)", peer: peer)
            } else {
                log(.error, "传输", "非可靠发送失败", "\(error)", peer: peer)
            }
            return false
        }
    }

    // MARK: - Sending session / business frames

    @discardableResult
    func sendPlain(payload: Data, to peer: GBPeer, didContext: OutgoingDIDContext) -> Bool {
        var flag: GBSessionFlag = []
        if didContext.hasSrcDID { flag.insert(.hasSrcDID) }
        if didContext.hasDstDID { flag.insert(.hasDstDID) }
        let src = didContext.hasSrcDID ? configuration.did : nil
        let dst = didContext.hasDstDID ? didContext.dstDID : nil
        let frame = GBSessionFrame(flag: flag, srcDID: src, dstDID: dst, payload: payload)
        do {
            let wire = try GBSessionCodec.encodePlain(frame)
            return sendTransportMessage(wire, to: peer)
        } catch {
            log(.error, "会话", "明文帧编码失败", "\(error)", peer: peer)
            return false
        }
    }

    @discardableResult
    func sendEncrypted(_ payload: Data, session: SessionState, unreliableOnly: Bool = false) -> Bool {
        guard !session.closed, sessions[session.localSessionID] === session else {
            return false
        }
        let msgID = session.txMsgID
        guard msgID != 0 else { return false }
        var flag: GBSessionFlag = []
        if session.didContext.hasSrcDID { flag.insert(.hasSrcDID) }
        if session.didContext.hasDstDID { flag.insert(.hasDstDID) }
        let src = session.didContext.hasSrcDID ? configuration.did : nil
        let dst = session.didContext.hasDstDID ? session.didContext.dstDID : nil
        let wire: Data
        do {
            wire = try session.cipher.seal(
                plaintext: payload,
                msgID: msgID,
                flag: flag,
                srcDID: src,
                dstDID: dst
            )
        } catch {
            log(.error, "会话", "加密会话帧失败", "\(error)", peer: session.peer)
            return false
        }
        let sent = sendTransportMessage(wire, to: session.peer, unreliableOnly: unreliableOnly)
        guard sent else { return false }
        let now = clock()
        session.lastActivity = now
        if msgID == UInt32.max {
            log(.warning, "会话", "发送 MsgID 即将耗尽，关闭会话", "SessionID \(session.localSessionID)", peer: session.peer)
            removeSession(session, reason: "MsgID 耗尽")
        } else {
            session.txMsgID = msgID + 1
        }
        return true
    }

    @discardableResult
    func sendResponse(opcode: UInt8, data: Data, context: IncomingContext) -> Bool {
        var payload = Data([opcode])
        payload.append(data)
        if let session = context.session {
            return sendEncrypted(payload, session: session)
        }
        return sendPlain(payload: payload, to: context.peer, didContext: context.replyDID)
    }

    func sendAssociationResponse(opcode: UInt8, data: Data, to peer: GBPeer, context: IncomingContext?) -> Bool {
        if let context {
            return sendResponse(opcode: opcode, data: data, context: context)
        }
        return sendPlain(payload: Data([opcode]) + data, to: peer, didContext: OutgoingDIDContext())
    }

    // MARK: - Session message routing

    func handleSessionMessageInternal(_ message: Data, from peer: GBPeer) {
        guard let first = message.first else { return }
        if first & GBSessionFlag.encrypted.rawValue != 0 {
            let envelope: GBSessionCodec.EncryptedEnvelope
            do {
                envelope = try GBSessionCodec.parseEncryptedEnvelope(message)
            } catch {
                log(.debug, "会话", "丢弃非法加密会话帧", "\(error)", peer: peer)
                return
            }
            guard let session = sessions[envelope.sessionID], session.peer == peer, !session.closed else {
                log(.debug, "会话", "未知会话标识，丢弃", "SessionID \(envelope.sessionID)", peer: peer)
                return
            }
            let now = clock()
            if now - session.createdAt >= GBStackConstants.maxSessionLifetime {
                log(.info, "会话", "会话超过最大生存期", "SessionID \(session.localSessionID)", peer: peer)
                removeSession(session, reason: "超过最大生存期")
                return
            }
            let frame: GBSessionFrame
            do {
                frame = try session.cipher.open(message)
            } catch {
                log(.debug, "会话", "会话帧认证失败，丢弃", "\(error)", peer: peer)
                return
            }
            guard let msgID = frame.msgID else { return }
            guard msgID > session.rxMsgID else {
                log(.debug, "会话", "丢弃重放或旧 MsgID", "MsgID \(msgID) <= \(session.rxMsgID)", peer: peer)
                return
            }
            session.rxMsgID = msgID
            session.lastActivity = now
            var outgoing = OutgoingDIDContext()
            outgoing.hasSrcDID = frame.flag.contains(.hasDstDID)
            outgoing.hasDstDID = frame.flag.contains(.hasSrcDID)
            outgoing.dstDID = outgoing.hasDstDID ? frame.srcDID : nil
            session.didContext = outgoing
            let context = IncomingContext(peer: peer, session: session, replyDID: outgoing, encrypted: true)
            handleBusinessPayload(frame.payload, context: context)
        } else {
            let frame: GBSessionFrame
            do {
                frame = try GBSessionCodec.decodePlain(message)
            } catch {
                log(.debug, "会话", "丢弃非法明文会话帧", "\(error)", peer: peer)
                return
            }
            guard !frame.flag.contains(.group) else {
                log(.warning, "会话", "暂不支持组播会话帧，丢弃", "", peer: peer)
                return
            }
            var outgoing = OutgoingDIDContext()
            outgoing.hasSrcDID = frame.flag.contains(.hasDstDID)
            outgoing.hasDstDID = frame.flag.contains(.hasSrcDID)
            outgoing.dstDID = outgoing.hasDstDID ? frame.srcDID : nil
            let context = IncomingContext(peer: peer, session: nil, replyDID: outgoing, encrypted: false)
            handleBusinessPayload(frame.payload, context: context)
        }
    }

    func handleBusinessPayload(_ payload: Data, context: IncomingContext) {
        guard let opcode = payload.first else { return }
        let data = payload.count > 1 ? Data(payload.dropFirst()) : Data()

        if let _ = context.session {
            switch opcode {
            case GBOpCode.sessionClose:
                handleSessionClose(data: data, context: context)
            case GBOpCode.heartbeat:
                log(.debug, "心跳", "收到心跳", "", peer: context.peer)
            case GBOpCode.assocQueryRequest:
                handleAssocQuery(data: data, context: context)
            case GBOpCode.assocDeleteRequest:
                handleAssocDelete(data: data, context: context)
            case GBOpCode.productInfoRequest:
                handleProductInfoRequest(data: data, context: context)
            case GBOpCode.localModelRequest:
                handleLocalModelRequest(data: data, context: context)
            case GBOpCode.propertyReadRequest:
                handlePropertyRead(data: data, context: context)
            case GBOpCode.propertyWriteRequest:
                handlePropertyWrite(data: data, context: context)
            case GBOpCode.timedPropertyWriteRequest:
                handleTimedPropertyWrite(data: data, context: context)
            case GBOpCode.actionInvokeRequest:
                handleActionInvoke(data: data, context: context)
            case GBOpCode.timedActionInvokeRequest:
                handleTimedActionInvoke(data: data, context: context)
            case GBOpCode.netConfigRequest:
                handleNetConfigRequest(data: data, context: context)
            case GBOpCode.netConfigResponse, GBOpCode.netConfigResult:
                log(.debug, "业务", "忽略设备侧响应操作码", String(format: "0x%02X", opcode), peer: context.peer)
            case GBOpCode.sessionReq, GBOpCode.sessionRsp, GBOpCode.sessionFinish:
                log(.warning, "会话", "加密会话内收到会话建立操作码，忽略", String(format: "0x%02X", opcode), peer: context.peer)
            case GBOpCode.pbkdfParamReq ... GBOpCode.provisionResult:
                log(.warning, "关联", "加密会话内收到配置关联操作码，忽略", String(format: "0x%02X", opcode), peer: context.peer)
            case GBOpCode.pbirReportUnused:
                break
            default:
                sendResponse(opcode: GBOpCode.unsupported, data: Data([opcode]), context: context)
                log(.warning, "业务", "不支持的操作码", String(format: "0x%02X", opcode), peer: context.peer)
            }
            return
        }

        // Plaintext security-session layer.
        switch opcode {
        case GBOpCode.pbkdfParamReq:
            handlePBKDFParamReq(data: data, context: context)
        case GBOpCode.pake1:
            handlePake1(data: data, context: context)
        case GBOpCode.pake3:
            handlePake3(data: data, context: context)
        case GBOpCode.attestReq:
            handleAttestReq(data: data, context: context)
        case GBOpCode.provisionConfig:
            handleProvisionConfig(data: data, context: context)
        case GBOpCode.sessionReq:
            handleSessionReq(data: data, context: context)
        case GBOpCode.sessionFinish:
            handleSessionFinish(data: data, context: context)
        case GBOpCode.productInfoRequest:
            handleProductInfoRequest(data: data, context: context)
        case GBOpCode.localModelRequest:
            handleLocalModelRequest(data: data, context: context)
        case GBOpCode.assocQueryRequest, GBOpCode.assocDeleteRequest,
             GBOpCode.propertyReadRequest, GBOpCode.propertyWriteRequest,
             GBOpCode.timedPropertyWriteRequest, GBOpCode.actionInvokeRequest,
             GBOpCode.timedActionInvokeRequest, GBOpCode.sessionClose,
             GBOpCode.heartbeat, GBOpCode.assocDeleteNotify,
             GBOpCode.netConfigRequest:
            log(.warning, "安全", "该操作码需要已建立的加密会话，忽略", String(format: "0x%02X", opcode), peer: context.peer)
        case GBOpCode.pbkdfParamResp, GBOpCode.pake2, GBOpCode.pakeResult,
             GBOpCode.attestResp, GBOpCode.provisionResult, GBOpCode.sessionRsp,
             GBOpCode.assocQueryResponse, GBOpCode.assocDeleteResponse,
             GBOpCode.netConfigResponse, GBOpCode.netConfigResult:
            log(.debug, "安全", "忽略设备侧响应操作码", String(format: "0x%02X", opcode), peer: context.peer)
        case GBOpCode.propertyReadResponse, GBOpCode.propertyWriteResponse,
             GBOpCode.actionInvokeResponse, GBOpCode.propertyReport, GBOpCode.eventReport:
            log(.debug, "业务", "忽略上报/响应操作码", String(format: "0x%02X", opcode), peer: context.peer)
        default:
            sendResponse(opcode: GBOpCode.unsupported, data: Data([opcode]), context: context)
            log(.warning, "业务", "不支持的操作码", String(format: "0x%02X", opcode), peer: context.peer)
        }
    }

    // MARK: - Session close

    func handleSessionClose(data: Data, context: IncomingContext) {
        guard let session = context.session else { return }
        let reason = data.first ?? 0
        removeSession(session, reason: "对端关闭会话，原因 \(reason)")
    }

    func removeSession(_ session: SessionState, reason: String) {
        guard sessions[session.localSessionID] === session else { return }
        session.wipe()
        sessions.removeValue(forKey: session.localSessionID)
        log(.info, "会话", "会话已清除", "SessionID \(session.localSessionID)，\(reason)", peer: session.peer)
        notifyStateChanged()
    }

    func removePendingSession(reason: String) {
        guard let pending = pendingSession else { return }
        pendingSession = nil
        log(.info, "会话", "清除半开会话", "SessionID \(pending.localSessionID)，\(reason)", peer: pending.peer)
    }

    // MARK: - Heartbeat / timers

    @discardableResult
    func sendHeartbeatInternal(to session: SessionState) -> Bool {
        let ok = sendEncrypted(Data([GBOpCode.heartbeat]), session: session)
        if ok {
            log(.debug, "心跳", "已发送心跳", "SessionID \(session.localSessionID)", peer: session.peer)
        }
        return ok
    }

    public func sendHeartbeat() {
        performOnQueue {
            for session in sessions.values {
                _ = sendHeartbeatInternal(to: session)
            }
        }
    }

    public func tick(now: TimeInterval? = nil) {
        performOnQueue {
            tickInternal(now: now ?? clock())
        }
    }

    func tickInternal(now: TimeInterval) {
        for context in peers.values {
            context.transport.tick(now: now)
        }

        if let pending = pendingSession, now >= pending.expiresAt {
            removePendingSession(reason: "会话协商超时")
        }

        for session in Array(sessions.values) {
            if !session.closed && now - session.createdAt >= GBStackConstants.maxSessionLifetime {
                removeSession(session, reason: "超过最大生存期")
            }
        }

        if windowOpen, let deadline = windowDeadline, now >= deadline {
            closeAssociationWindowInternal(auto: true)
        }

        if let pending = pendingAssociation, !pending.pakeCompleted, now >= pending.pakeDeadline {
            handlePakeTimeout(pending: pending)
        }

        if configuration.heartbeatEnabled {
            let period = TimeInterval(configuration.heartbeatPeriod)
            if period > 0 {
                for session in Array(sessions.values) where !session.closed {
                    if now - session.lastActivity >= period {
                        _ = sendHeartbeatInternal(to: session)
                    }
                }
            }
        }
    }

    // MARK: - Association window

    func closeAssociationWindowInternal(auto: Bool) {
        guard windowOpen || windowDeadline != nil else { return }
        windowOpen = false
        windowDeadline = nil
        pendingAssociation = nil
        cachedAttestResponse = nil
        cachedProvisionResponse = nil
        log(.info, "关联", auto ? "配置关联窗口已超时关闭" : "配置关联窗口已关闭", "累计失败 \(failedAttempts)")
        refreshAdvertisement()
        notifyStateChanged()
    }

    public func openAssociationWindow(duration: TimeInterval? = nil) {
        performOnQueue {
            let effective = duration ?? configuration.associationWindowDuration
            windowOpen = true
            windowDeadline = clock() + effective
            failedAttempts = 0
            log(.info, "关联", "配置关联窗口已打开", "有效时长 \(Int(effective)) 秒")
            refreshAdvertisement()
            notifyStateChanged()
        }
    }

    public func closeAssociationWindow() {
        performOnQueue {
            guard windowOpen || pendingAssociation != nil else { return }
            windowOpen = false
            windowDeadline = nil
            pendingAssociation = nil
            cachedAttestResponse = nil
            cachedProvisionResponse = nil
            log(.info, "关联", "配置关联窗口已关闭", "累计失败 \(failedAttempts)")
            refreshAdvertisement()
            notifyStateChanged()
        }
    }

    // MARK: - Factory reset / local control

    func performFactoryReset(openWindow: Bool) {
        for session in sessions.values {
            session.wipe()
        }
        sessions.removeAll()
        pendingSession = nil
        pendingAssociation = nil
        cachedAttestResponse = nil
        cachedProvisionResponse = nil
        peers.removeAll()
        aclRecords.removeAll()
        _ = aclStorage.save(aclRecords)
        runtime.resetDefaults()
        timeSynced = false
        syncedUTC = 0
        syncUptime = 0
        failedAttempts = 0
        if openWindow {
            windowOpen = true
            windowDeadline = clock() + configuration.associationWindowDuration
        } else {
            windowOpen = false
            windowDeadline = nil
        }
        log(.warning, "关联", "设备已恢复出厂设置", openWindow ? "重新进入配置关联状态" : "")
        refreshAdvertisement()
        notifyStateChanged()
    }

    public func factoryReset(openWindow: Bool = true) {
        performOnQueue {
            performFactoryReset(openWindow: openWindow)
        }
    }

    // MARK: - Local APIs for the simulator UI

    public func setProperty(tag: UInt16, value: GBValue, report: Bool = true) throws {
        try withQueue {
            guard let property = runtime.property(tag: tag) else {
                throw GBInstanceError.notWritable("属性不存在 tag=\(tag)")
            }
            try property.setValue(value)
            if report && configuration.autoReportChanges && property.isNotifiable {
                reportPropertyInternal(property)
            }
            notifyStateChanged()
        }
    }

    public func reportProperty(tag: UInt16) {
        performOnQueue {
            guard let property = runtime.property(tag: tag) else { return }
            reportPropertyInternal(property)
        }
    }

    func reportPropertyInternal(_ property: GBProperty) {
        guard let wire = try? property.wireValueData else {
            log(.error, "业务", "属性上报编码失败", property.name)
            return
        }
        let payload = Data([GBOpCode.propertyReport]) + GBTLVItem.encode([GBTLVItem(tag: property.tag, value: wire)])
        var sentCount = 0
        for session in Array(sessions.values) where !session.closed && session.canRead {
            if sendEncrypted(payload, session: session) { sentCount += 1 }
        }
        log(.info, "业务", "上报属性 0x\(String(format: "%04X", property.tag))", property.name, peer: nil)
        if sentCount == 0 {
            log(.debug, "业务", "当前无具备读权限的会话，未发送属性上报")
        }
    }

    public func emitEvent(cid: Int, eid: Int, arguments: [UInt8: GBValue] = [:]) {
        performOnQueue {
            guard let event = runtime.event(cid: cid, eid: eid) else {
                log(.warning, "业务", "事件不存在", "CID=\(cid) EID=\(eid)")
                return
            }
            emitEventInternal(event: event, arguments: arguments)
        }
    }

    func emitEventInternal(event: GBEventInstance, arguments: [UInt8: GBValue]) {
        let serviceTemplate = runtime.services[event.serviceIID]?.template
        var nested: [(tag: UInt8, value: Data)] = []
        for argument in event.definition.arguments {
            guard let propertyTemplate = serviceTemplate?.property(forTypeURN: argument.type) else { continue }
            let pid = UInt8(truncatingIfNeeded: propertyTemplate.iid)
            let value: GBValue
            if let provided = arguments[pid] {
                value = provided
            } else if let runtimeProperty = runtime.property(cid: event.serviceIID, pid: propertyTemplate.iid) {
                value = runtimeProperty.value.current
            } else {
                value = GBDeviceInstance.defaultValue(for: propertyTemplate)
            }
            guard let wire = try? GBValueCodec.encode(value, format: propertyTemplate.parsedFormat, scaleByte: propertyTemplate.scaleDecimals) else {
                log(.error, "业务", "事件参数编码失败", GBNaming.name(fromTypeURN: propertyTemplate.type))
                continue
            }
            nested.append((tag: pid, value: wire))
        }
        let valueData = nested.isEmpty ? Data() : GBTLVItem.encodeNested(nested)
        let itemData = encodeBusinessTLV(tag: event.tag, value: valueData)
        let payload = Data([GBOpCode.eventReport]) + itemData
        for session in Array(sessions.values) where !session.closed && session.canRead {
            _ = sendEncrypted(payload, session: session)
        }
        log(.info, "业务", "上报事件 0x\(String(format: "%04X", event.tag))", event.name)
    }

    public func setActionHandler(tag: UInt16, handler: (([UInt8: GBValue]) throws -> [UInt8: GBValue])?) {
        performOnQueue {
            let cid = Int(tag >> 8)
            let aid = Int(tag & 0xFF)
            runtime.action(cid: cid, aid: aid)?.handler = handler
        }
    }

    // MARK: - Business TLV helpers

    /// Normal business TLV: tag(2 BE) + variable length + value.
    func encodeBusinessTLV(tag: UInt16, value: Data) -> Data {
        var out = Data()
        out.append(UInt8(truncatingIfNeeded: tag >> 8))
        out.append(UInt8(truncatingIfNeeded: tag))
        if let length = try? GBVarLength.encode(value.count) {
            out.append(length)
        }
        out.append(value)
        return out
    }

    /// Failure TLV: tag(2 BE) + Length=0x00 + feedback u16 LE.
    func encodeFailureTLV(tag: UInt16, feedback: UInt16) -> Data {
        var out = Data()
        out.append(UInt8(truncatingIfNeeded: tag >> 8))
        out.append(UInt8(truncatingIfNeeded: tag))
        out.append(0x00)
        out.appendLE(feedback)
        return out
    }
}

private extension GBOpCode {
    /// Placeholder never used; keeps switch grouping explicit.
    static let pbirReportUnused: UInt8 = 0xFE
}
