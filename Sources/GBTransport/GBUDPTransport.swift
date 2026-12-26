import Foundation
import Network

/// Underlying link for a GB peer. IP (UDP) peers are keyed by host/port;
/// BLE peers are keyed by a connection identifier (the NimBLE conn handle on
/// the device side, or the peripheral identifier on the controller side).
public enum GBPeerBearer: String, Hashable, Sendable {
    case ip
    case ble
}

/// A remote GB peer. IP peers are identified by host and UDP port; BLE peers
/// are identified by a bearer-specific connection identifier.
public struct GBPeer: Hashable, Sendable, CustomStringConvertible {
    public let host: String
    public let port: UInt16
    public let bearer: GBPeerBearer
    /// Non-nil only for BLE peers.
    public let bleIdentifier: String?

    public init(host: String, port: UInt16) {
        self.host = host
        self.port = port
        self.bearer = .ip
        self.bleIdentifier = nil
    }

    public init(bleIdentifier: String) {
        self.host = "ble"
        self.port = 0
        self.bearer = .ble
        self.bleIdentifier = bleIdentifier
    }

    public init(bleConnHandle: UInt16) {
        self.init(bleIdentifier: "conn-\(bleConnHandle)")
    }

    public var isBLE: Bool { bearer == .ble }
    public var isNonIP: Bool { bearer != .ip }

    public var description: String {
        if let bleIdentifier { return "BLE(\(bleIdentifier))" }
        return "\(host):\(port)"
    }

    /// Derives a peer from a Network.framework endpoint, dropping IPv6 scope
    /// suffixes so the same device always maps to the same key.
    public init?(endpoint: NWEndpoint) {
        guard case let .hostPort(host, port) = endpoint else { return nil }
        var text = "\(host)"
        if let percent = text.firstIndex(of: "%") {
            text = String(text[text.startIndex..<percent])
        }
        self.host = text
        self.port = port.rawValue
        self.bearer = .ip
        self.bleIdentifier = nil
    }
}

/// UDP server for GB datagrams. Protocol-agnostic: moves opaque datagrams
/// between peers and lets the stack below decide their meaning.
public final class GBUDPTransport {

    public enum State: Equatable, Sendable {
        case idle
        case listening(port: UInt16)
        case failed(String)
    }

    /// Called for every inbound datagram.
    public var onDatagram: ((_ data: Data, _ peer: GBPeer) -> Void)?
    /// Called when the listener becomes ready or fails.
    public var onStateChange: ((State) -> Void)?

    public let queue: DispatchQueue

    private let requestedPort: UInt16
    private let lock = NSLock()
    private var listener: NWListener?
    private var inbound: [GBPeer: NWConnection] = [:]
    private var outbound: [GBPeer: OutboundConnection] = [:]
    private var state: State = .idle

    public init(port: UInt16 = 0, queue: DispatchQueue? = nil) {
        self.requestedPort = port
        self.queue = queue ?? DispatchQueue(label: "io.openxiot.gb.udp")
    }

    /// The port actually bound (useful when `requestedPort` is 0).
    public var localPort: UInt16? {
        lock.lock()
        defer { lock.unlock() }
        if case let .listening(port) = state { return port }
        return nil
    }

    public var currentState: State {
        lock.lock()
        defer { lock.unlock() }
        return state
    }

    // MARK: - Lifecycle

    public func start() throws {
        let parameters = NWParameters.udp
        parameters.allowLocalEndpointReuse = true
        let nwPort = requestedPort == 0 ? NWEndpoint.Port.any : NWEndpoint.Port(rawValue: requestedPort)!
        let listener = try NWListener(using: parameters, on: nwPort)

        listener.stateUpdateHandler = { [weak self] newState in
            guard let self else { return }
            switch newState {
            case .ready:
                self.updateState(.listening(port: listener.port?.rawValue ?? self.requestedPort))
            case let .failed(error):
                self.updateState(.failed("\(error)"))
            case .cancelled:
                self.updateState(.idle)
            default:
                break
            }
        }

        listener.newConnectionHandler = { [weak self] connection in
            self?.accept(connection)
        }

        lock.lock()
        self.listener = listener
        lock.unlock()
        listener.start(queue: queue)
    }

    public func stop() {
        lock.lock()
        let listener = self.listener
        let outbound = self.outbound
        let inbound = self.inbound
        self.listener = nil
        self.outbound.removeAll()
        self.inbound.removeAll()
        lock.unlock()

        listener?.cancel()
        for connection in outbound.values {
            connection.connection.cancel()
        }
        for connection in inbound.values {
            connection.cancel()
        }
        updateState(.idle)
    }

    // MARK: - Sending

    /// Sends a datagram to a peer, reusing an existing inbound flow if present.
    public func send(_ data: Data, to peer: GBPeer) {
        lock.lock()
        let inboundConnection = inbound[peer]
        let existing = outbound[peer]
        lock.unlock()

        if let inboundConnection {
            inboundConnection.send(content: data, completion: .contentProcessed { _ in })
            return
        }
        if let existing {
            existing.send(data)
            return
        }
        guard let port = NWEndpoint.Port(rawValue: peer.port) else { return }
        sendOnNewFlow(
            data,
            to: .hostPort(host: NWEndpoint.Host(peer.host), port: port),
            peer: peer
        )
    }

    private func sendOnNewFlow(_ data: Data, to endpoint: NWEndpoint, peer: GBPeer) {
        let parameters = NWParameters.udp
        parameters.allowLocalEndpointReuse = true
        let connection = NWConnection(to: endpoint, using: parameters)
        let flow = OutboundConnection(connection: connection, queue: queue) { [weak self] data in
            self?.onDatagram?(data, peer)
        }
        lock.lock()
        outbound[peer] = flow
        lock.unlock()
        flow.start()
        flow.send(data)
    }

    // MARK: - Receiving

    private func accept(_ connection: NWConnection) {
        connection.stateUpdateHandler = { [weak self] newState in
            guard let self else { return }
            switch newState {
            case .ready:
                if let peer = GBPeer(endpoint: connection.endpoint) {
                    self.lock.lock()
                    self.inbound[peer] = connection
                    self.lock.unlock()
                }
                self.receive(on: connection)
            case let .failed(error):
                self.updateState(.failed("\(error)"))
            default:
                break
            }
        }
        connection.start(queue: queue)
    }

    private func receive(on connection: NWConnection) {
        connection.receiveMessage { [weak self] data, _, _, error in
            guard let self else { return }
            if let data, !data.isEmpty, let peer = GBPeer(endpoint: connection.endpoint) {
                self.onDatagram?(data, peer)
            }
            if error == nil {
                self.receive(on: connection)
            }
        }
    }

    private func updateState(_ newState: State) {
        lock.lock()
        state = newState
        lock.unlock()
        onStateChange?(newState)
    }

    // MARK: - Outbound flow

    private final class OutboundConnection {
        let connection: NWConnection
        private let queue: DispatchQueue
        private let onReceive: (Data) -> Void
        private var pending: [Data] = []
        private var ready = false
        private let lock = NSLock()

        init(connection: NWConnection, queue: DispatchQueue, onReceive: @escaping (Data) -> Void) {
            self.connection = connection
            self.queue = queue
            self.onReceive = onReceive
        }

        func start() {
            connection.stateUpdateHandler = { [weak self] state in
                guard let self, case .ready = state else { return }
                self.lock.lock()
                self.ready = true
                let pending = self.pending
                self.pending.removeAll()
                self.lock.unlock()
                for data in pending {
                    self.write(data)
                }
                self.receiveLoop()
            }
            connection.start(queue: queue)
        }

        private func receiveLoop() {
            connection.receiveMessage { [weak self] data, _, _, error in
                guard let self else { return }
                if let data, !data.isEmpty {
                    self.onReceive(data)
                }
                if error == nil {
                    self.receiveLoop()
                }
            }
        }

        func send(_ data: Data) {
            lock.lock()
            if ready {
                lock.unlock()
                write(data)
            } else {
                pending.append(data)
                lock.unlock()
            }
        }

        private func write(_ data: Data) {
            connection.send(content: data, completion: .contentProcessed { _ in })
        }
    }
}
