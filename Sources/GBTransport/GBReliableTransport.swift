import Foundation
import GBCodec
import GBCrypto

/// Events reported by the transport layer to its upper layer.
public enum GBTransportEvent: Equatable, Sendable {
    /// Parameter sync completed and local transport state was reset.
    case syncCompleted
    /// Result-code notification (ERR_RETRY_EXCEEDED, ERR_EXCEED_MAX_SIZE, ...).
    case result(GBTransportResultCode, detail: String)
    /// A partially received message was dropped because the reassembly timer expired.
    case reassemblyTimedOut
}

/// Per-peer application transport state machine (Part 1 §7.1.2).
///
/// Handles parameter sync, reliable fragmentation/reassembly, cumulative ACK,
/// delayed ACK, retransmission with exponential backoff, fast retransmit and
/// unreliable single-frame messages. All timing is driven by `tick(now:)` so
/// tests can advance a virtual clock deterministically.
public final class GBReliableTransport {

    public struct Configuration: Sendable {
        public var mss: Int = GBTransportConstants.defaultMSS
        public var txWindow: UInt8 = GBTransportConstants.defaultWindow
        public var maxRxBuf: UInt16 = GBTransportConstants.defaultMaxRxBuf
        public var initialRetransmitTimeout: TimeInterval = GBTransportConstants.defaultRetransmitTimeout
        public var maxRetransmitTimeout: TimeInterval = GBTransportConstants.maxRetransmitTimeout
        public var maxRetransmits: Int = GBTransportConstants.maxRetransmits
        public var syncTimeout: TimeInterval = GBTransportConstants.defaultSyncTimeout
        public var maxSyncRetransmits: Int = GBTransportConstants.maxSyncRetransmits
        public var delayedAckInterval: TimeInterval = GBTransportConstants.delayedAckInterval
        public var reassemblyTimeout: TimeInterval = GBTransportConstants.reassemblyTimeout

        public init() {}
    }

    public struct StateSnapshot: Equatable, Sendable {
        public let isSynced: Bool
        public let txNext: UInt8
        public let rxNext: UInt8
        public let unackedCount: Int
        public let unsentCount: Int
        public let retryCount: Int
        public let retransmitTimeout: TimeInterval
        public let peerWindow: UInt8
        public let peerMaxRxBuf: UInt16
    }

    private struct OutboundRecord {
        let seq: UInt8
        let type: GBReliableFrameType
        let payload: Data
    }

    private struct ReassemblyContext {
        var buffer: Data
        let startedAt: TimeInterval
    }

    private struct PendingSync {
        let nonce: Data
        var retries: Int
        var deadline: TimeInterval
    }

    /// Transport parameters. `mss` may be updated for non-IP bearers once the
    /// link MTU is negotiated (Part 1 §7.1.5: BLE/SLE MSS = ATT_MTU - 7).
    public private(set) var configuration: Configuration
    public let sendRaw: (Data) -> Void
    public var onMessage: ((Data) -> Void)?
    public var onEvent: ((GBTransportEvent) -> Void)?

    private let clock: () -> TimeInterval
    private let randomBytes: (Int) -> Data

    // Sync state
    private var pendingSync: PendingSync?
    private var responderNonce: Data?
    private(set) var isSynced = false
    private var peerWindow: UInt8 = GBTransportConstants.defaultWindow
    private var peerMaxRxBuf: UInt16 = GBTransportConstants.defaultMaxRxBuf

    // Sender state
    private var txNext: UInt8 = 0
    private var unacked: [OutboundRecord] = []
    private var unsent: [OutboundRecord] = []
    private var lastAckSeq: UInt8 = 255
    private var fastRetransmitDone = false
    private var retryCount = 0
    private var currentRTO: TimeInterval
    private var retransmitDeadline: TimeInterval?

    // Receiver state
    private var rxNext: UInt8 = 0
    private var lastDeliveredSeq: UInt8?
    private var inOrderSinceAck = 0
    private var delayedAckDeadline: TimeInterval?
    private var reassembly: ReassemblyContext?
    private var inDiscardState = false

    public init(
        configuration: Configuration = Configuration(),
        clock: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
        randomBytes: @escaping (Int) -> Data = { GBCrypto.randomBytes($0) },
        sendRaw: @escaping (Data) -> Void
    ) {
        self.configuration = configuration
        self.clock = clock
        self.randomBytes = randomBytes
        self.sendRaw = sendRaw
        self.currentRTO = configuration.initialRetransmitTimeout
    }

    /// Updates the application-layer MSS used for fragmentation and
    /// unreliable-frame sizing. Intended to be called before parameter sync
    /// (or after the BLE/SLE link negotiates a new ATT MTU / MTU).
    public func setMSS(_ mss: Int) {
        configuration.mss = max(1, mss)
    }

    public var localParams: GBTransportParams {
        GBTransportParams(
            txWindow: configuration.txWindow,
            maxRxBuf: configuration.maxRxBuf,
            syncNonce: Data(repeating: 0, count: 4)
        )
    }

    private func makeParams(withNonce nonce: Data) -> GBTransportParams {
        GBTransportParams(txWindow: configuration.txWindow, maxRxBuf: configuration.maxRxBuf, syncNonce: nonce)
    }

    public var snapshot: StateSnapshot {
        StateSnapshot(
            isSynced: isSynced,
            txNext: txNext,
            rxNext: rxNext,
            unackedCount: unacked.count,
            unsentCount: unsent.count,
            retryCount: retryCount,
            retransmitTimeout: currentRTO,
            peerWindow: peerWindow,
            peerMaxRxBuf: peerMaxRxBuf
        )
    }

    /// Sender window: limited by peer MAX_RX_BUF / MSS and by 127 (§7.1.2.3.2).
    public var sendWindow: Int {
        let byBuffer = Int(peerMaxRxBuf) / max(1, configuration.mss)
        return max(1, min(GBTransportConstants.maxWindow, byBuffer))
    }

    // MARK: - Sync

    /// Starts the three-way parameter sync handshake as initiator.
    public func initiateSync(now: TimeInterval? = nil) {
        let timestamp = resolveNow(now)
        let nonce = randomBytes(4)
        pendingSync = PendingSync(nonce: Data(nonce.prefix(4)), retries: 0, deadline: timestamp + configuration.syncTimeout)
        emit(.syncRequest())
    }

    /// Handles an incoming sync response/confirm as responder or initiator.
    public func receiveSyncResponse(_ frame: GBTransportFrame, now: TimeInterval? = nil) {
        let timestamp = resolveNow(now)
        guard let params = frame.params, params.syncNonce.count == 4 else { return }
        guard pendingSync != nil else { return }
        // SyncConfirm echoes the random value from the SyncResponse (not the
        // locally generated request nonce) per §7.1.2.3.1 step c).
        let nonce = params.syncNonce
        peerWindow = params.txWindow
        peerMaxRxBuf = params.maxRxBuf
        resetTransportState(now: timestamp)
        pendingSync = nil
        emit(.syncConfirm(params: makeParams(withNonce: nonce)))
        isSynced = true
        onEvent?(.syncCompleted)
    }

    public func receiveSyncConfirm(_ frame: GBTransportFrame, now: TimeInterval? = nil) {
        let timestamp = resolveNow(now)
        guard let params = frame.params, params.syncNonce.count == 4 else { return }
        guard let expected = responderNonce, params.syncNonce == expected else { return }
        peerWindow = params.txWindow
        peerMaxRxBuf = params.maxRxBuf
        resetTransportState(now: timestamp)
        responderNonce = nil
        isSynced = true
        onEvent?(.syncCompleted)
    }

    private func receiveSyncRequest(_ frame: GBTransportFrame, now: TimeInterval) {
        let nonce = Data(randomBytes(4).prefix(4))
        responderNonce = nonce
        emit(.syncResponse(params: makeParams(withNonce: nonce)))
    }

    private func resetTransportState(now: TimeInterval) {
        txNext = 0
        unacked.removeAll()
        unsent.removeAll()
        lastAckSeq = 255
        fastRetransmitDone = false
        retryCount = 0
        currentRTO = configuration.initialRetransmitTimeout
        retransmitDeadline = nil
        rxNext = 0
        lastDeliveredSeq = nil
        inOrderSinceAck = 0
        delayedAckDeadline = nil
        reassembly = nil
        inDiscardState = false
    }

    // MARK: - Sending

    /// Sends a reliable message, fragmenting into MSS-sized frames.
    public func sendReliable(_ message: Data, now: TimeInterval? = nil) throws {
        guard isSynced else { throw GBTransportError.notSynced }
        let limit = min(Int(peerMaxRxBuf), GBTransportConstants.maxMessageSize)
        guard message.count <= limit else {
            throw GBTransportError.messageTooLarge(message.count, limit: limit)
        }
        let mss = max(1, configuration.mss)
        if message.count <= mss {
            unsent.append(OutboundRecord(seq: 0, type: .endOrSingle, payload: message))
        } else {
            var offset = 0
            var isFirst = true
            while offset < message.count {
                let end = min(offset + mss, message.count)
                let chunk = message.subdata(in: offset..<end)
                let isLast = end == message.count
                let type: GBReliableFrameType
                if isFirst && isLast {
                    type = .endOrSingle
                } else if isFirst {
                    type = .start
                } else if isLast {
                    type = .endOrSingle
                } else {
                    type = .middle
                }
                unsent.append(OutboundRecord(seq: 0, type: type, payload: chunk))
                offset = end
                isFirst = false
            }
        }
        drainUnsent(now: resolveNow(now))
    }

    /// Sends a single unreliable datagram frame; fails if it exceeds MSS.
    public func sendUnreliable(_ payload: Data) throws {
        guard payload.count <= configuration.mss else {
            throw GBTransportError.messageTooLarge(payload.count, limit: configuration.mss)
        }
        emit(.unreliable(payload: payload))
    }

    private func drainUnsent(now: TimeInterval) {
        guard isSynced else { return }
        let window = sendWindow
        var sentAny = false
        while unacked.count < window, !unsent.isEmpty {
            var record = unsent.removeFirst()
            record = OutboundRecord(seq: txNext, type: record.type, payload: record.payload)
            txNext = txNext &+ 1
            unacked.append(record)
            emitReliable(record)
            sentAny = true
        }
        if sentAny, retransmitDeadline == nil {
            retransmitDeadline = now + currentRTO
        }
    }

    private func emitReliable(_ record: OutboundRecord) {
        emit(.reliable(type: record.type, seq: record.seq, payload: record.payload))
    }

    private func emit(_ frame: GBTransportFrame) {
        guard let data = try? frame.encoded() else { return }
        sendRaw(data)
    }

    // MARK: - Receiving

    /// Handles one parsed transport frame from the peer.
    public func receive(_ frame: GBTransportFrame, now: TimeInterval? = nil) {
        let timestamp = resolveNow(now)
        if frame.flag.isReliable {
            guard isSynced, let seq = frame.seq else { return }
            switch GBReliableFrameType(rawValue: frame.flag.type) {
            case .ack:
                handleAck(seq, now: timestamp)
            case .start, .middle, .endOrSingle:
                handleReliableData(type: GBReliableFrameType(rawValue: frame.flag.type) ?? .endOrSingle, seq: seq, payload: frame.payload, now: timestamp)
            case nil:
                return
            }
        } else {
            switch GBUnreliableFrameType(rawValue: frame.flag.type) {
            case .data:
                onMessage?(frame.payload)
            case .syncRequest:
                receiveSyncRequest(frame, now: timestamp)
            case .syncResponse:
                receiveSyncResponse(frame, now: timestamp)
            case .syncConfirm:
                receiveSyncConfirm(frame, now: timestamp)
            case nil:
                return
            }
        }
    }

    private func handleReliableData(type: GBReliableFrameType, seq: UInt8, payload: Data, now: TimeInterval) {
        let diff = (Int(seq) - Int(rxNext) + 256) % 256
        if diff == 0 {
            rxNext = rxNext &+ 1
            lastDeliveredSeq = seq
            inOrderSinceAck += 1
            deliver(type: type, payload: payload, now: now)
            let wndThreshold = max(1, Int(peerWindow))
            if type == .endOrSingle || inOrderSinceAck >= wndThreshold {
                sendAck(now: now)
            } else {
                delayedAckDeadline = now + configuration.delayedAckInterval
            }
        } else if diff >= 1 && diff <= 127 {
            // Out-of-order: drop and immediately report the cumulative ACK
            // unless no in-order frame has arrived yet.
            delayedAckDeadline = nil
            if let last = lastDeliveredSeq {
                sendAck(seq: last, now: now)
            }
        } else {
            // Duplicate: drop and resend the cumulative ACK immediately.
            delayedAckDeadline = nil
            if let last = lastDeliveredSeq {
                sendAck(seq: last, now: now)
            }
        }
    }

    private func deliver(type: GBReliableFrameType, payload: Data, now: TimeInterval) {
        let limit = Int(configuration.maxRxBuf)
        switch type {
        case .start:
            if payload.count > limit {
                reassembly = nil
                inDiscardState = true
                onEvent?(.result(.exceedMaxSize, detail: "首片长度 \(payload.count) 超过 MAX_RX_BUF \(limit)"))
                return
            }
            reassembly = ReassemblyContext(buffer: payload, startedAt: now)
        case .middle:
            if inDiscardState { return }
            guard var context = reassembly else { return }
            if context.buffer.count + payload.count > limit {
                reassembly = nil
                inDiscardState = true
                onEvent?(.result(.exceedMaxSize, detail: "重组长度超过 MAX_RX_BUF \(limit)"))
                return
            }
            context.buffer.append(payload)
            reassembly = context
        case .endOrSingle:
            if inDiscardState {
                inDiscardState = false
                return
            }
            if var context = reassembly {
                if context.buffer.count + payload.count > limit {
                    reassembly = nil
                    onEvent?(.result(.exceedMaxSize, detail: "重组长度超过 MAX_RX_BUF \(limit)"))
                    return
                }
                context.buffer.append(payload)
                reassembly = nil
                onMessage?(context.buffer)
            } else {
                if payload.count > limit {
                    onEvent?(.result(.exceedMaxSize, detail: "单帧长度 \(payload.count) 超过 MAX_RX_BUF \(limit)"))
                    return
                }
                onMessage?(payload)
            }
        case .ack:
            return
        }
    }

    private func sendAck(now: TimeInterval) {
        if let last = lastDeliveredSeq {
            sendAck(seq: last, now: now)
        } else {
            delayedAckDeadline = nil
        }
    }

    private func sendAck(seq: UInt8, now: TimeInterval) {
        inOrderSinceAck = 0
        delayedAckDeadline = nil
        emit(.ack(seq: seq))
    }

    // MARK: - ACK handling

    private func handleAck(_ ackSeq: UInt8, now: TimeInterval) {
        guard isSynced, !unacked.isEmpty else { return }
        let diff = (Int(ackSeq) - Int(lastAckSeq) + 256) % 256
        if diff >= 1 && diff <= 127 {
            guard let index = unacked.firstIndex(where: { $0.seq == ackSeq }) else {
                return
            }
            unacked.removeFirst(index + 1)
            lastAckSeq = ackSeq
            fastRetransmitDone = false
            retryCount = 0
            currentRTO = configuration.initialRetransmitTimeout
            if unacked.isEmpty {
                retransmitDeadline = nil
            } else {
                retransmitDeadline = now + currentRTO
            }
            drainUnsent(now: now)
        } else if diff == 0 {
            if !fastRetransmitDone && !unacked.isEmpty {
                fastRetransmitDone = true
                retransmitAllUnacked(now: now)
            }
        }
    }

    private func retransmitAllUnacked(now: TimeInterval) {
        for record in unacked {
            emitReliable(record)
        }
        if retransmitDeadline == nil, !unacked.isEmpty {
            retransmitDeadline = now + currentRTO
        }
    }

    // MARK: - Timers

    /// Advances timers (delayed ACK, retransmission, sync timeout, reassembly).
    public func tick(now: TimeInterval? = nil) {
        let timestamp = resolveNow(now)

        if let deadline = delayedAckDeadline, timestamp >= deadline {
            delayedAckDeadline = nil
            if let last = lastDeliveredSeq, inOrderSinceAck > 0 {
                sendAck(seq: last, now: timestamp)
            }
        }

        if let pending = pendingSync, timestamp >= pending.deadline {
            if pending.retries >= configuration.maxSyncRetransmits {
                pendingSync = nil
                onEvent?(.result(.retryExceeded, detail: "同步请求超过最大重传次数"))
            } else {
                var updated = pending
                updated.retries += 1
                updated.deadline = timestamp + configuration.syncTimeout
                pendingSync = updated
                emit(.syncRequest())
            }
        }

        if let deadline = retransmitDeadline, timestamp >= deadline, !unacked.isEmpty {
            if retryCount >= configuration.maxRetransmits {
                let count = unacked.count + unsent.count
                unacked.removeAll()
                unsent.removeAll()
                retransmitDeadline = nil
                retryCount = 0
                currentRTO = configuration.initialRetransmitTimeout
                onEvent?(.result(.retryExceeded, detail: "可靠传输超过最大重传次数，丢弃 \(count) 帧"))
            } else {
                retryCount += 1
                currentRTO = min(currentRTO * 2, configuration.maxRetransmitTimeout)
                retransmitAllUnacked(now: timestamp)
                retransmitDeadline = timestamp + currentRTO
            }
        } else if retransmitDeadline != nil && unacked.isEmpty {
            retransmitDeadline = nil
        }

        if let context = reassembly, timestamp - context.startedAt >= configuration.reassemblyTimeout {
            reassembly = nil
            inDiscardState = true
            onEvent?(.reassemblyTimedOut)
        }
    }

    private func resolveNow(_ explicit: TimeInterval?) -> TimeInterval {
        explicit ?? clock()
    }
}
