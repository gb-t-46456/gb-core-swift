import Foundation
import GBDeviceCoreKit

/// Bearer currently used by the inspector client.
public enum InspectorTransportKind: String, Equatable, Sendable {
    case udp
    case ble
}

/// Point-in-time view of the controller's connection, transport and session
/// state, safe to render from the UI.
public struct GBInspectorSnapshot: Equatable, Sendable {
    public var state: InspectorConnectionState
    public var peer: String?
    public var localPort: UInt16?
    public var transportStats: GBReliableTransport.StateSnapshot?
    public var deviceDIDHex: String?
    public var controllerDIDHex: String
    public var session: GBSessionInfo?
    public var ltkHex: String?
    public var ltkIDHex: String?
    public var transportKind: InspectorTransportKind = .udp
    public var bleIdentifier: String?
    public var attMTU: UInt16?
    public var mss: Int?

    public init(
        state: InspectorConnectionState = .idle,
        peer: String? = nil,
        localPort: UInt16? = nil,
        transportStats: GBReliableTransport.StateSnapshot? = nil,
        deviceDIDHex: String? = nil,
        controllerDIDHex: String = "",
        session: GBSessionInfo? = nil,
        ltkHex: String? = nil,
        ltkIDHex: String? = nil,
        transportKind: InspectorTransportKind = .udp,
        bleIdentifier: String? = nil,
        attMTU: UInt16? = nil,
        mss: Int? = nil
    ) {
        self.state = state
        self.peer = peer
        self.localPort = localPort
        self.transportStats = transportStats
        self.deviceDIDHex = deviceDIDHex
        self.controllerDIDHex = controllerDIDHex
        self.session = session
        self.ltkHex = ltkHex
        self.ltkIDHex = ltkIDHex
        self.transportKind = transportKind
        self.bleIdentifier = bleIdentifier
        self.attMTU = attMTU
        self.mss = mss
    }
}

/// LAN controller that drives the GB smart-home protocol against a device.
///
/// The engine owns a serial queue shared by the UDP listener and the reliable
/// transport. Every protocol layer is logged through `logger`: raw UDP
/// datagrams (transport), plaintext/encrypted session frames, business
/// opcodes, and cryptographic intermediates (association/session).
public final class GBInspectorClient: @unchecked Sendable {
    // MARK: Public hooks

    public let logger: InspectorLogger
    public var onLog: ((InspectorLogEntry) -> Void)? {
        get { logger.onEntry }
        set { logger.onEntry = newValue }
    }
    public var onConnectionStateChange: ((InspectorConnectionState) -> Void)?
    public var onPropertyReport: ((GBPropertyReport) -> Void)?
    public var onEventReport: ((GBEventReport) -> Void)?
    public var onACLDeleteNotification: ((GBACLDeleteNotification) -> Void)?
    public var onSessionClosed: ((UInt8) -> Void)?

    // MARK: Queue-owned state

    private let queue: DispatchQueue
    private let queueKey = DispatchSpecificKey<UInt8>()
    private let customSendDatagram: ((Data, GBPeer) -> Void)?
    private let transportConfiguration: GBReliableTransport.Configuration
    private let connectTimeout: TimeInterval

    private var controllerDIDData: Data
    private var deviceDIDData: Data?
    private var peer: GBPeer?
    private var udp: GBUDPTransport?
    private var bleLink: BLELink?
    private var transport: GBReliableTransport?
    private var timer: DispatchSourceTimer?
    private var localPortValue: UInt16?
    private var netConfigResultBuffer: GBNetConfigResult?

    private var connectingToken: UUID?
    private var connectContinuation: CheckedContinuation<Void, Error>?

    private var hasAssociated = false
    private var cipher: GBSessionCipher?
    private var sessionInfo: GBSessionInfo?
    private var txMsgID: UInt32 = 1
    private var rxMsgID: UInt32 = 0
    private var storedLTK: Data?
    private var storedLTKID: Data?

    private var waiters: [Waiter] = []
    private var modelCollector: ModelCollector?

    // MARK: Init

    public init(
        logger: InspectorLogger = InspectorLogger(),
        controllerDID: Data? = nil,
        transportConfiguration: GBReliableTransport.Configuration = .init(),
        connectTimeout: TimeInterval = 6,
        sendDatagram: ((Data, GBPeer) -> Void)? = nil
    ) {
        self.logger = logger
        self.controllerDIDData = Self.fixedDID(controllerDID)
        self.transportConfiguration = transportConfiguration
        self.connectTimeout = connectTimeout
        self.customSendDatagram = sendDatagram
        self.queue = DispatchQueue(label: "io.openxiot.gb.inspector.client")
        self.queue.setSpecific(key: queueKey, value: 1)
    }

    deinit {
        timer?.cancel()
        udp?.stop()
    }

    // MARK: Public state accessors

    public func snapshot() -> GBInspectorSnapshot {
        performOnQueue { makeSnapshotLocked() }
    }

    public var currentState: InspectorConnectionState {
        performOnQueue { makeStateLocked() }
    }

    public func setControllerDID(_ did: Data) {
        performOnQueue {
            controllerDIDData = Self.fixedDID(did)
            log(.debug, .system, "Controller DID set", controllerDIDData.hexString)
        }
    }

    public var controllerDID: Data {
        performOnQueue { controllerDIDData }
    }

    // MARK: Connection lifecycle

    /// Opens the local UDP socket and performs the transport parameter sync
    /// handshake with `host:port`.
    public func connect(host: String, port: UInt16, deviceDIDHex: String? = nil) async throws {
        let did: Data?
        if let deviceDIDHex, !deviceDIDHex.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let cleaned = deviceDIDHex.filter { !$0.isWhitespace }
            guard let parsed = Data(hex: cleaned), parsed.count == 11 else {
                throw InspectorError.encoding("Device DID must be 22 hex characters (11 bytes)")
            }
            did = parsed
        } else {
            did = nil
        }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            queue.async { [weak self] in
                guard let self else {
                    continuation.resume(throwing: InspectorError.cancelled)
                    return
                }
                self.beginConnectLocked(host: host, port: port, did: did, continuation: continuation)
            }
        }
    }

    /// Connects to a BLE peripheral by its CoreBluetooth identifier, using
    /// already-connected GATT characteristics to exchange complete transport
    /// frames. `attMTU` is the negotiated ATT MTU; the application MSS is
    /// `max(23, attMTU) - 7`.
    public func connectBLE(
        identifier: String,
        attMTU: UInt16,
        deviceDIDHex: String? = nil,
        send: @escaping (Data) -> Void
    ) async throws {
        let trimmed = identifier.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw InspectorError.encoding("BLE identifier must not be empty")
        }
        let did: Data?
        if let deviceDIDHex, !deviceDIDHex.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let cleaned = deviceDIDHex.filter { !$0.isWhitespace }
            guard let parsed = Data(hex: cleaned), parsed.count == 11 else {
                throw InspectorError.encoding("Device DID must be 22 hex characters (11 bytes)")
            }
            did = parsed
        } else {
            did = nil
        }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            queue.async { [weak self] in
                guard let self else {
                    continuation.resume(throwing: InspectorError.cancelled)
                    return
                }
                self.beginConnectBLELocked(
                    identifier: trimmed,
                    attMTU: attMTU,
                    did: did,
                    send: send,
                    continuation: continuation
                )
            }
        }
    }

    /// Updates the BLE ATT MTU after GATT connection setup or a CoreBluetooth
    /// MTU change notification, adjusting the transport MSS accordingly.
    public func updateBLEAttMTU(_ attMTU: UInt16) {
        performOnQueue {
            guard var link = bleLink else { return }
            link.attMTU = attMTU
            bleLink = link
            let effective = GBStackConstants.bleEffectiveAttMTU(attMTU)
            let mss = GBStackConstants.bleMSS(forAttMTU: attMTU)
            if let transport, transport.configuration.mss != mss {
                transport.setMSS(mss)
                log(
                    .info,
                    .transport,
                    "Updated BLE transport MSS",
                    "attMTU=\(effective) mss=\(mss) peer=\(peer?.description ?? "-")",
                    direction: .local
                )
            }
            notifyStateChangeLocked()
        }
    }

    /// Feeds one complete transport frame received as a GATT notification on
    /// characteristic 0xFFF1 into the controller.
    public func handleBLEFrame(_ data: Data) {
        queue.async { [weak self] in
            guard let self else { return }
            guard self.transport != nil, let peer = self.peer, peer.isBLE else {
                self.log(
                    .debug,
                    .transport,
                    "Drop RX BLE frame (no BLE transport)",
                    "bytes=\(data.count)",
                    direction: .rx,
                    hex: data
                )
                return
            }
            self.receiveDatagramLocked(data, from: peer)
        }
    }

    /// Tears down the connection, cancelling pending requests and timers.
    public func disconnect() {
        performOnQueue {
            let endpoint = peer?.description ?? "-"
            let wasActive = transport != nil || udp != nil || peer != nil || connectingToken != nil
            if let continuation = connectContinuation {
                connectContinuation = nil
                connectingToken = nil
                teardownLocked(failWaitersWith: .cancelled)
                continuation.resume(throwing: InspectorError.cancelled)
                log(.info, .system, "Connect cancelled", endpoint)
                notifyStateChangeLocked()
                return
            }
            teardownLocked(failWaitersWith: .cancelled)
            if wasActive {
                log(.info, .system, "Disconnected", "peer=\(endpoint)")
            }
            notifyStateChangeLocked()
        }
    }

    // MARK: Product info / local model

    public func readProductInfo(encrypted: Bool = false) async throws -> GBProductInfo {
        let body: Data
        if encrypted {
            body = try await requestEncrypted(
                opcode: GBOpCode.productInfoRequest,
                data: Data(),
                expected: GBOpCode.productInfoResponse,
                expectedName: "ProductInfoResponse",
                timeout: 5
            )
        } else {
            body = try await requestPlain(
                opcode: GBOpCode.productInfoRequest,
                data: Data(),
                expected: GBOpCode.productInfoResponse,
                expectedName: "ProductInfoResponse",
                timeout: 5
            )
        }
        let info = try Self.parseProductInfo(body)
        log(
            .info,
            .productInfo,
            "Product info decoded",
            "modelID=\(info.modelIDHex) category=\(info.categoryCode.hexString) heartbeat=\(info.heartbeatPeriod)s storage=\(GBProtocolNames.storageType(info.modelStorageType)) feature=0x\(String(format: "%02X", info.feature)) queryID=\(info.productInfoQueryID)",
            direction: .local,
            opcode: GBOpCode.productInfoResponse,
            hex: info.modelID
        )
        return info
    }

    public func queryModel(jobID: UInt32? = nil, offset: UInt32 = 0) async throws -> GBModelQueryResult {
        guard offset == 0 else {
            throw InspectorError.modelTransfer("Resume offset queries are not supported by the inspector")
        }
        let resolvedJob: UInt32
        if let jobID {
            resolvedJob = jobID == 0 ? 1 : jobID
        } else {
            let bytes = GBCrypto.randomBytes(4)
            var value = UInt32(bytes[0]) | UInt32(bytes[1]) << 8 | UInt32(bytes[2]) << 16 | UInt32(bytes[3]) << 24
            if value == 0 { value = 1 }
            resolvedJob = value
        }
        return try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<GBModelQueryResult, Error>) in
            queue.async { [weak self] in
                guard let self else {
                    continuation.resume(throwing: InspectorError.cancelled)
                    return
                }
                guard self.transport?.snapshot.isSynced == true else {
                    continuation.resume(throwing: InspectorError.notConnected)
                    return
                }
                guard self.cipher != nil else {
                    continuation.resume(throwing: InspectorError.sessionNotEstablished)
                    return
                }
                guard self.modelCollector == nil else {
                    continuation.resume(throwing: InspectorError.modelTransfer("Another local model query is in progress"))
                    return
                }
                let collector = ModelCollector(jobID: resolvedJob, continuation: continuation)
                self.modelCollector = collector
                let id = collector.id
                self.queue.asyncAfter(deadline: .now() + 15) { [weak self] in
                    guard let self, self.modelCollector?.id == id else { return }
                    self.failModelCollectorLocked(.timeout("local model query"), logFailure: true)
                }
                var request = Data()
                request.appendLE(resolvedJob)
                request.appendLE(UInt32(0))
                self.log(
                    .info,
                    .model,
                    "Query local model",
                    "jobID=\(resolvedJob) offset=0",
                    direction: .tx,
                    opcode: GBOpCode.localModelRequest
                )
                do {
                    try self.sendEncryptedLocked(opcode: GBOpCode.localModelRequest, data: request)
                } catch {
                    self.modelCollector = nil
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    // MARK: Association

    public func associate(
        passcode: String,
        source: GBPasscodeSource,
        unitName: String = "GB Inspector",
        unitID: Data? = nil,
        requestCertChain: Bool = true
    ) async throws -> GBAssociationResult {
        try await associate(
            passcode: Data(passcode.utf8),
            source: source,
            unitName: unitName,
            unitID: unitID,
            requestCertChain: requestCertChain
        )
    }

    public func associate(
        passcode: Data,
        source: GBPasscodeSource,
        unitName: String = "GB Inspector",
        unitID: Data? = nil,
        requestCertChain: Bool = true
    ) async throws -> GBAssociationResult {
        let nameBytes = Data(unitName.utf8)
        guard nameBytes.count <= 16 else {
            throw InspectorError.encoding("Unit name must be at most 16 UTF-8 bytes")
        }
        if source != .noOOB, passcode.isEmpty {
            throw InspectorError.encoding("Passcode must not be empty")
        }
        let did = try performOnQueue { () throws -> Data in
            guard let did = deviceDIDData, did.count == 11 else {
                throw InspectorError.deviceDIDMissing
            }
            guard transport?.snapshot.isSynced == true else {
                throw InspectorError.notConnected
            }
            return did
        }
        let resolvedUnitID = unitID ?? GBCrypto.randomBytes(11)
        guard resolvedUnitID.count == 11 else {
            throw InspectorError.encoding("UnitID must be 11 bytes")
        }

        log(
            .info,
            .association,
            "Association start",
            "source=\(GBProtocolNames.passcodeSource(source)) deviceDID=\(did.hexString) unitID=\(resolvedUnitID.hexString) unitName=\(unitName) requestCertChain=\(requestCertChain)"
        )

        // PBKDFParamReq / Resp
        let initRandom = GBCrypto.randomBytes(32)
        var pbkdfRequest = Data()
        pbkdfRequest.append(initRandom)
        pbkdfRequest.append(0x00) // cipher suite
        pbkdfRequest.append(source.rawValue)
        pbkdfRequest.append(0x00) // hasParams: ask the device for salt/iterations
        log(
            .debug,
            .crypto,
            "PBKDFParamReq build",
            "initRandom=\(initRandom.hexString) cipherSuite=0 passcodeSource=\(String(format: "0x%02X", source.rawValue)) hasParams=0",
            direction: .local,
            opcode: GBOpCode.pbkdfParamReq,
            hex: initRandom
        )
        let pbkdfResponse = try await requestPlain(
            opcode: GBOpCode.pbkdfParamReq,
            data: pbkdfRequest,
            expected: GBOpCode.pbkdfParamResp,
            expectedName: "PBKDFParamResp",
            timeout: 8
        )
        let pbkdf = try Self.parsePBKDFResponse(pbkdfResponse, expectedInitRandom: initRandom, source: source)
        log(
            .info,
            .association,
            "PBKDF parameters received",
            "salt=\(pbkdf.salt.hexString) saltLength=\(pbkdf.salt.count) iterations=\(pbkdf.iterations) responseRandom=\(pbkdf.responderRandom.hexString)",
            direction: .local,
            opcode: GBOpCode.pbkdfParamResp
        )

        let context = GBPAKE.context(pbkdfRequestPayload: pbkdfRequest, pbkdfResponsePayload: pbkdfResponse)
        let pakePasscode: Data
        let deriveSalt: Data
        let deriveIterations: Int
        if source == .noOOB {
            pakePasscode = GBPAKE.noOOBPasscode
            deriveSalt = GBPAKE.noOOBSalt
            deriveIterations = GBPAKE.noOOIterations
        } else {
            pakePasscode = passcode
            deriveSalt = pbkdf.salt
            deriveIterations = pbkdf.iterations
        }
        guard deriveIterations > 0 else {
            throw InspectorError.invalidResponse("PBKDF iterations must be positive")
        }
        let (w0, w1) = GBPAKE.derivePasswordValues(
            passcode: pakePasscode,
            salt: deriveSalt,
            iterations: deriveIterations
        )
        log(
            .debug,
            .crypto,
            "PBKDF password values",
            "context=\(context.hexString) salt=\(deriveSalt.hexString) iterations=\(deriveIterations) w0=\(Data(w0.bigEndianBytes).hexString) w1=\(Data(w1.bigEndianBytes).hexString)",
            direction: .local,
            hex: deriveSalt
        )

        // PAKE1 (prover round 1) / PAKE2
        let x = Self.randomScalar()
        let round1 = GBPAKE.proverRound1(w0: w0, w1: w1, x: x)
        log(
            .debug,
            .crypto,
            "PAKE prover round 1",
            "x=\(Data(x.bigEndianBytes).hexString) pA(uncompressed)=\(round1.pAUncompressed.hexString)",
            direction: .local,
            opcode: GBOpCode.pake1,
            hex: round1.pACompressed
        )
        let pake2Response = try await requestPlain(
            opcode: GBOpCode.pake1,
            data: round1.pACompressed,
            expected: GBOpCode.pake2,
            expectedName: "Pake2",
            timeout: 8
        )
        guard !pake2Response.isEmpty else {
            throw InspectorError.invalidResponse("Empty Pake2 response")
        }
        if pake2Response.count == 1 {
            throw InspectorError.association(code: pake2Response[0])
        }
        guard pake2Response.count == 66 else {
            throw InspectorError.invalidResponse("Pake2 length \(pake2Response.count), expected 66")
        }
        guard pake2Response[0] == 0 else {
            throw InspectorError.association(code: pake2Response[0])
        }
        let pB = Data(pake2Response[1..<34])
        let cB = Data(pake2Response[34..<66])
        log(
            .debug,
            .crypto,
            "PAKE2 received",
            "pB=\(pB.hexString) cB=\(cB.hexString)",
            direction: .local,
            opcode: GBOpCode.pake2
        )
        let round2: GBPAKE.ProverRound2
        do {
            round2 = try GBPAKE.proverRound2(round1: round1, pB: pB, cB: cB, context: context)
        } catch {
            throw InspectorError.crypto("PAKE round 2 failed: \(error)")
        }
        log(
            .debug,
            .crypto,
            "PAKE prover round 2",
            "cA=\(round2.cA.hexString) kae=\(round2.kae.hexString)",
            direction: .local,
            opcode: GBOpCode.pake3,
            hex: round2.cA
        )
        let pakeResult = try await requestPlain(
            opcode: GBOpCode.pake3,
            data: round2.cA,
            expected: GBOpCode.pakeResult,
            expectedName: "PakeResult",
            timeout: 8
        )
        guard pakeResult.count == 1 else {
            throw InspectorError.invalidResponse("PakeResult length \(pakeResult.count), expected 1")
        }
        guard pakeResult[0] == 0 else {
            throw InspectorError.association(code: pakeResult[0])
        }

        let kae = round2.kae
        let ke = Data(kae.suffix(16))
        let material = GBPAKE.keyDerivationMaterial(ke: ke)
        log(
            .info,
            .crypto,
            "PAKE complete",
            "ke=\(ke.hexString) i2rKey=\(material.i2rKey.hexString) r2iKey=\(material.r2iKey.hexString) attestationChallenge=\(material.attestationChallenge.hexString)",
            direction: .local,
            hex: kae
        )

        // Attestation
        let attestNonce = GBCrypto.randomBytes(16)
        var attestPlain = attestNonce
        attestPlain.append(requestCertChain ? 0x01 : 0x00)
        let attestRequest: Data
        do {
            attestRequest = try GBCrypto.seal(
                attestPlain,
                key: material.i2rKey,
                nonce: Self.nonce(0x41),
                aad: Data(),
                micLength: 8
            )
        } catch {
            throw InspectorError.crypto("Seal AttestReq failed: \(error)")
        }
        log(
            .debug,
            .crypto,
            "Seal AttestReq",
            "nonce=\(Self.nonce(0x41).hexString) plaintext=\(attestPlain.hexString) sealed=\(attestRequest.hexString)",
            direction: .local,
            opcode: GBOpCode.attestReq,
            hex: attestRequest
        )
        let attestResponse = try await requestPlain(
            opcode: GBOpCode.attestReq,
            data: attestRequest,
            expected: GBOpCode.attestResp,
            expectedName: "AttestResp",
            timeout: 8
        )
        guard !attestResponse.isEmpty else {
            throw InspectorError.invalidResponse("Empty AttestResp")
        }
        guard attestResponse[0] == 0 else {
            throw InspectorError.association(code: attestResponse[0])
        }
        guard attestResponse.count > 1 else {
            throw InspectorError.invalidResponse("AttestResp missing ciphertext")
        }
        let openedAttest: Data?
        do {
            openedAttest = try GBCrypto.open(
                Data(attestResponse.dropFirst()),
                key: material.r2iKey,
                nonce: Self.nonce(0x42),
                aad: Data(),
                micLength: 8
            )
        } catch {
            throw InspectorError.crypto("Open AttestResp failed: \(error)")
        }
        guard let openedAttest else {
            throw InspectorError.crypto("AttestResp authentication failed")
        }
        guard openedAttest.count >= 64 else {
            throw InspectorError.invalidResponse("AttestResp plaintext \(openedAttest.count) B, expected at least 64")
        }
        let signature = Data(openedAttest.prefix(64))
        var certChain = Data()
        if openedAttest.count > 64 {
            guard openedAttest.count >= 66 else {
                throw InspectorError.invalidResponse("AttestResp missing chain length")
            }
            let chainLength = Int(openedAttest[64]) << 8 | Int(openedAttest[65])
            guard openedAttest.count == 66 + chainLength else {
                throw InspectorError.invalidResponse("AttestResp chain length \(chainLength) does not match payload \(openedAttest.count) B")
            }
            certChain = Data(openedAttest[66..<(66 + chainLength)])
        }
        let attestation = GBAttestationResult(
            nonce: attestNonce,
            signature: signature,
            certChain: certChain,
            requestedChain: requestCertChain
        )
        let expectedDigest = GBCrypto.sha256(attestNonce + material.attestationChallenge)
        log(
            .info,
            .crypto,
            "Attestation verified (sealed response opened)",
            "signature=\(signature.hexString) certChainLength=\(certChain.count) expectedSignatureDigest=SHA256(nonce||challenge)=\(expectedDigest.hexString)",
            direction: .local,
            opcode: GBOpCode.attestResp,
            hex: signature
        )

        // ProvisionConfig / ProvisionResult
        let provisionMaterial = GBCrypto.hkdf(
            ikm: ke,
            salt: kae,
            info: Data("provision".utf8),
            length: 32
        )
        let ltk = Data(provisionMaterial.prefix(16))
        let sk = Data(provisionMaterial.suffix(16))
        let ltkID = Data(GBCrypto.sha256(ltk).prefix(4))
        let utc = UInt32(Date().timeIntervalSince1970)
        var utcData = Data()
        utcData.appendLE(utc)
        let tlvs = TLV8Item.encode([
            TLV8Item(tag: 0x00, value: did),
            TLV8Item(tag: 0x01, value: utcData),
            TLV8Item(tag: 0x02, value: resolvedUnitID),
            TLV8Item(tag: 0x03, value: nameBytes),
        ])
        let encryptedProvision: Data
        do {
            encryptedProvision = try GBCrypto.seal(
                tlvs,
                key: sk,
                nonce: Self.nonce(0x43),
                aad: Data(),
                micLength: 8
            )
        } catch {
            throw InspectorError.crypto("Seal ProvisionConfig failed: \(error)")
        }
        log(
            .info,
            .crypto,
            "ProvisionConfig build",
            "DID=\(did.hexString) UTC=\(utc) UnitID=\(resolvedUnitID.hexString) UnitName=\(unitName) ltk=\(ltk.hexString) ltkID=\(ltkID.hexString) sk=\(sk.hexString) nonce=\(Self.nonce(0x43).hexString)",
            direction: .local,
            opcode: GBOpCode.provisionConfig,
            hex: encryptedProvision
        )
        let provisionResponse = try await requestPlain(
            opcode: GBOpCode.provisionConfig,
            data: encryptedProvision,
            expected: GBOpCode.provisionResult,
            expectedName: "ProvisionResult",
            timeout: 8
        )
        guard !provisionResponse.isEmpty else {
            throw InspectorError.invalidResponse("Empty ProvisionResult")
        }
        guard provisionResponse[0] == 0 else {
            throw InspectorError.association(code: provisionResponse[0])
        }
        guard provisionResponse.count == 13 else {
            throw InspectorError.invalidResponse("ProvisionResult length \(provisionResponse.count), expected 13")
        }
        let openedProvision: Data?
        do {
            openedProvision = try GBCrypto.open(
                Data(provisionResponse.dropFirst()),
                key: sk,
                nonce: Self.nonce(0x44),
                aad: Data(),
                micLength: 8
            )
        } catch {
            throw InspectorError.crypto("Open ProvisionResult failed: \(error)")
        }
        guard let openedProvision else {
            throw InspectorError.crypto("ProvisionResult authentication failed")
        }
        guard openedProvision == ltkID else {
            throw InspectorError.crypto(
                "ProvisionResult LTKID mismatch: expected \(ltkID.hexString), got \(openedProvision.hexString)"
            )
        }

        let result = GBAssociationResult(
            ltk: ltk,
            ltkID: ltkID,
            unitID: resolvedUnitID,
            unitName: unitName,
            utc: utc,
            salt: pbkdf.salt,
            iterations: pbkdf.iterations,
            passcodeSource: source,
            pakeTranscript: kae,
            attestation: attestation
        )
        performOnQueue {
            hasAssociated = true
            storedLTK = ltk
            storedLTKID = ltkID
            log(
                .info,
                .association,
                "Association succeeded",
                "ltk=\(ltk.hexString) ltkID=\(ltkID.hexString) unitID=\(resolvedUnitID.hexString) unitName=\(unitName)",
                direction: .local
            )
            notifyStateChangeLocked()
        }
        return result
    }

    // MARK: Session establishment / maintenance

    public func establishSession(
        ltk: Data,
        ltkID: Data,
        controllerSessionID: UInt16? = nil,
        utc: UInt32? = nil
    ) async throws -> GBSessionInfo {
        guard ltk.count == 16 else {
            throw InspectorError.encoding("LTK must be 16 bytes")
        }
        guard ltkID.count == 4 else {
            throw InspectorError.encoding("LTKID must be 4 bytes")
        }
        try performOnQueue {
            guard let did = deviceDIDData, did.count == 11 else {
                throw InspectorError.deviceDIDMissing
            }
            guard transport?.snapshot.isSynced == true else {
                throw InspectorError.notConnected
            }
            _ = did
        }

        let cScalar = Self.randomScalar()
        let cPub = P256.encodeCompressed(P256.publicKey(for: cScalar))
        let authKey = GBCrypto.hkdf(ikm: ltk, salt: Data(), info: Data("auth_psk".utf8), length: 32)
        let fullHMAC = GBCrypto.hmac(key: authKey, message: cPub)
        let cHMAC = Data(fullHMAC.suffix(16))
        var sessionRequest = Data([0x00])
        sessionRequest.append(ltkID)
        sessionRequest.append(cPub)
        sessionRequest.append(cHMAC)
        log(
            .info,
            .crypto,
            "SessionReq build",
            "cPriv=\(Data(cScalar.bigEndianBytes).hexString) cPub=\(cPub.hexString) authKey=\(authKey.hexString) cHMAC=\(cHMAC.hexString) ltkID=\(ltkID.hexString)",
            direction: .local,
            opcode: GBOpCode.sessionReq,
            hex: sessionRequest
        )

        let sessionResponse = try await requestPlain(
            opcode: GBOpCode.sessionReq,
            data: sessionRequest,
            expected: GBOpCode.sessionRsp,
            expectedName: "SessionRsp",
            timeout: 6
        )
        guard !sessionResponse.isEmpty else {
            throw InspectorError.invalidResponse("Empty SessionRsp")
        }
        guard sessionResponse[0] == 0 else {
            throw InspectorError.session(code: sessionResponse[0])
        }
        guard sessionResponse.count == 60 else {
            throw InspectorError.invalidResponse("SessionRsp length \(sessionResponse.count), expected 60")
        }
        let dPub = Data(sessionResponse[1..<34])
        let dFinished = Data(sessionResponse[34..<60])
        let dPoint: P256Point
        do {
            dPoint = try P256.decode(dPub)
        } catch {
            throw InspectorError.crypto("Invalid device public key: \(error)")
        }
        guard !dPoint.isInfinity else {
            throw InspectorError.crypto("Device public key is the point at infinity")
        }
        let sharedSecret = P256.sharedSecret(privateScalar: cScalar, publicPoint: dPoint)
        let keyMaterial = GBCrypto.hkdf(
            ikm: sharedSecret,
            salt: ltk,
            info: Data("session".utf8),
            length: 32
        )
        let tk = Data(keyMaterial.prefix(16))
        let sk = Data(keyMaterial.suffix(16))
        let openedFinished: Data?
        do {
            openedFinished = try GBCrypto.open(
                dFinished,
                key: tk,
                nonce: Self.nonce(0x44),
                aad: Data(),
                micLength: 8
            )
        } catch {
            throw InspectorError.crypto("Open D_Finished failed: \(error)")
        }
        guard let openedFinished else {
            throw InspectorError.crypto("D_Finished authentication failed")
        }
        guard openedFinished.count == 18 else {
            throw InspectorError.invalidResponse("D_Finished plaintext \(openedFinished.count) B, expected 18")
        }
        guard Data(openedFinished.prefix(16)) == cHMAC else {
            throw InspectorError.crypto("D_Finished HMAC does not match C_HMAC")
        }
        let dSessionID = UInt16(openedFinished[16]) | UInt16(openedFinished[17]) << 8
        let localSessionID = controllerSessionID ?? Self.randomSessionID()
        let resolvedUTC = utc ?? UInt32(Date().timeIntervalSince1970)
        log(
            .debug,
            .crypto,
            "SessionRsp opened",
            "dPub=\(dPub.hexString) sharedSecret=\(sharedSecret.hexString) tk=\(tk.hexString) sk=\(sk.hexString) dFinishedPlain=\(openedFinished.hexString) deviceSessionID=\(dSessionID)",
            direction: .local,
            opcode: GBOpCode.sessionRsp
        )

        var cFinishedPlain = cHMAC
        cFinishedPlain.appendLE(localSessionID)
        cFinishedPlain.appendLE(resolvedUTC)
        let cFinished: Data
        do {
            cFinished = try GBCrypto.seal(
                cFinishedPlain,
                key: tk,
                nonce: Self.nonce(0x43),
                aad: Data(),
                micLength: 8
            )
        } catch {
            throw InspectorError.crypto("Seal C_Finished failed: \(error)")
        }
        log(
            .debug,
            .crypto,
            "C_Finished build",
            "plaintext=\(cFinishedPlain.hexString) nonce=\(Self.nonce(0x43).hexString) sealed=\(cFinished.hexString)",
            direction: .local,
            opcode: GBOpCode.sessionFinish,
            hex: cFinished
        )

        let info: GBSessionInfo = try await withCheckedThrowingContinuation { continuation in
            queue.async { [weak self] in
                guard let self else {
                    continuation.resume(throwing: InspectorError.cancelled)
                    return
                }
                guard self.transport?.snapshot.isSynced == true else {
                    continuation.resume(throwing: InspectorError.notConnected)
                    return
                }
                guard let did = self.deviceDIDData, did.count == 11 else {
                    continuation.resume(throwing: InspectorError.deviceDIDMissing)
                    return
                }
                do {
                    try self.sendPlainLocked(opcode: GBOpCode.sessionFinish, data: cFinished)
                } catch {
                    continuation.resume(throwing: error)
                    return
                }
                let micLength = (self.peer?.isNonIP == true)
                    ? GBSessionCodec.nonIPMICLength
                    : GBSessionCodec.ipMICLength
                let sessionCipher = GBSessionCipher(
                    sessionKey: sk,
                    localSessionID: localSessionID,
                    peerSessionID: dSessionID,
                    localDirection: 0,
                    micLength: micLength
                )
                self.cipher = sessionCipher
                self.txMsgID = 1
                self.rxMsgID = 0
                self.storedLTK = ltk
                self.storedLTKID = ltkID
                let established = GBSessionInfo(
                    controllerSessionID: localSessionID,
                    deviceSessionID: dSessionID,
                    ltkID: ltkID,
                    txMsgID: 1,
                    rxMsgID: 0,
                    utc: resolvedUTC,
                    establishedAt: Date(),
                    micLength: micLength
                )
                self.sessionInfo = established
                self.log(
                    .info,
                    .session,
                    "Session established",
                    "controllerSessionID=\(localSessionID)(0x\(String(format: "%04X", localSessionID))) deviceSessionID=\(dSessionID)(0x\(String(format: "%04X", dSessionID))) ltkID=\(ltkID.hexString) txMsgID=1 rxMsgID=0 utc=\(resolvedUTC) deviceDID=\(did.hexString) micLength=\(micLength)",
                    direction: .local
                )
                self.log(
                    .debug,
                    .crypto,
                    "Session keys installed",
                    "sessionKey(sk)=\(sk.hexString) obfuscationKey=\(sessionCipher.obfuscationKey.hexString) localDirection=0 peerDirection=1 micLength=\(micLength)",
                    direction: .local,
                    hex: keyMaterial
                )
                self.notifyStateChangeLocked()
                continuation.resume(returning: established)
            }
        }
        return info
    }

    public func closeSession(reason: UInt8 = 0) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            queue.async { [weak self] in
                guard let self else {
                    continuation.resume(throwing: InspectorError.cancelled)
                    return
                }
                guard self.cipher != nil else {
                    continuation.resume(throwing: InspectorError.sessionNotEstablished)
                    return
                }
                do {
                    try self.sendEncryptedLocked(opcode: GBOpCode.sessionClose, data: Data([reason]))
                } catch {
                    continuation.resume(throwing: error)
                    return
                }
                self.clearSessionLocked(reason: "controller closed session (reason \(reason))")
                self.notifyStateChangeLocked()
                continuation.resume()
            }
        }
    }

    public func sendHeartbeat() async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            queue.async { [weak self] in
                guard let self else {
                    continuation.resume(throwing: InspectorError.cancelled)
                    return
                }
                do {
                    try self.sendEncryptedLocked(opcode: GBOpCode.heartbeat, data: Data())
                    continuation.resume()
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    // MARK: NetConfig provisioning (BLE/SLE)

    /// Sends NetConfigReq (0x4F) over the active encrypted session and waits
    /// for NetConfigResp (0x50).
    public func requestNetConfig(
        _ request: GBNetConfigRequest,
        timeout: TimeInterval = GBStackConstants.netConfigResponseTimeout
    ) async throws -> GBNetConfigResponse {
        let encoded: Data
        do {
            encoded = try request.encode()
        } catch {
            throw InspectorError.encoding("NetConfigReq: \(error)")
        }
        performOnQueue {
            netConfigResultBuffer = nil
        }
        let body = try await requestEncrypted(
            opcode: GBOpCode.netConfigRequest,
            data: encoded,
            expected: GBOpCode.netConfigResponse,
            expectedName: "NetConfigResp",
            timeout: timeout
        )
        let response: GBNetConfigResponse
        do {
            response = try GBNetConfigResponse.decode(body)
        } catch {
            log(.error, .business, "NetConfigResp parse failed", "\(error)", direction: .rx, opcode: GBOpCode.netConfigResponse, hex: body)
            throw InspectorError.invalidResponse("NetConfigResp: \(error)")
        }
        log(
            response.isSuccess ? .info : .warning,
            .business,
            "NetConfigResp decoded",
            "RetCode=\(response.retCode) \(GBProtocolNames.netConfigRetCode(response.retCode)) StatusReport=\(response.statusReport ? 1 : 0) ssid=\(request.ssidString)",
            direction: .local,
            opcode: GBOpCode.netConfigResponse,
            hex: body
        )
        return response
    }

    /// Waits for an encrypted NetConfigResult (0x51) from the device. Results
    /// that arrived before this call are buffered and returned immediately.
    public func waitForNetConfigResult(
        timeout: TimeInterval = GBStackConstants.netConfigResultTimeout
    ) async throws -> GBNetConfigResult {
        let body: Data = try await withCheckedThrowingContinuation { continuation in
            queue.async { [weak self] in
                guard let self else {
                    continuation.resume(throwing: InspectorError.cancelled)
                    return
                }
                if let buffered = self.netConfigResultBuffer {
                    self.netConfigResultBuffer = nil
                    continuation.resume(returning: buffered.encode())
                    return
                }
                _ = self.addWaiterLocked(
                    requestOpcode: GBOpCode.netConfigRequest,
                    expectedOpcode: GBOpCode.netConfigResult,
                    expectedName: "NetConfigResult",
                    timeout: timeout,
                    continuation: continuation
                )
            }
        }
        let result: GBNetConfigResult
        do {
            result = try GBNetConfigResult.decode(body)
        } catch {
            throw InspectorError.invalidResponse("NetConfigResult: \(error)")
        }
        return result
    }

    /// Complete BLE/SLE NetConfig provisioning flow:
    /// NetConfigReq → NetConfigResp; when StatusReport=1 waits up to
    /// `resultTimeout` for NetConfigResult (0x51). Throws
    /// `InspectorError.netConfig(code:)` when either RetCode or StatusCode is
    /// non-zero. When StatusReport=0 the caller disconnects BLE and confirms
    /// via LAN mDNS discovery.
    public func configureNetwork(
        _ request: GBNetConfigRequest,
        responseTimeout: TimeInterval = GBStackConstants.netConfigResponseTimeout,
        resultTimeout: TimeInterval = GBStackConstants.netConfigResultTimeout
    ) async throws -> GBNetConfigProvisioningResult {
        let response = try await requestNetConfig(request, timeout: responseTimeout)
        guard response.isSuccess else {
            throw InspectorError.netConfig(code: response.retCode)
        }
        if response.statusReport {
            let result = try await waitForNetConfigResult(timeout: resultTimeout)
            guard result.isSuccess else {
                throw InspectorError.netConfig(code: result.statusCode)
            }
            return GBNetConfigProvisioningResult(response: response, result: result)
        }
        return GBNetConfigProvisioningResult(response: response, result: nil)
    }

    // MARK: Business operations

    public func readProperties(tags: [UInt16]) async throws -> GBPropertyReadResult {
        guard !tags.isEmpty else {
            throw InspectorError.encoding("At least one property tag is required")
        }
        let txid = Self.makeTxID()
        var request = Data([txid])
        for tag in tags {
            request.append(UInt8(truncatingIfNeeded: tag >> 8))
            request.append(UInt8(truncatingIfNeeded: tag))
        }
        let body = try await requestEncrypted(
            opcode: GBOpCode.propertyReadRequest,
            data: request,
            expected: GBOpCode.propertyReadResponse,
            expectedName: "PropertyReadResponse",
            timeout: 5
        )
        let result = try Self.parsePropertyReadResponse(body)
        log(
            .info,
            .business,
            "Property read decoded",
            "txid=\(result.txid) retCode=\(GBProtocolNames.businessRetCode(result.retCode)) entries=\(Self.describeBusinessEntries(result.entries))",
            direction: .local,
            opcode: GBOpCode.propertyReadResponse,
            hex: body
        )
        return result
    }

    public func writeProperties(
        _ items: [GBPropertyWriteItem],
        validTime: UInt32? = nil
    ) async throws -> GBPropertyWriteResult {
        guard !items.isEmpty else {
            throw InspectorError.encoding("At least one property write is required")
        }
        let txid = Self.makeTxID()
        var request = Data([txid])
        if let validTime {
            request.appendLE(validTime)
        }
        request.append(GBTLVItem.encode(items.map { GBTLVItem(tag: $0.tag, value: $0.value) }))
        let opcode = validTime == nil ? GBOpCode.propertyWriteRequest : GBOpCode.timedPropertyWriteRequest
        let body = try await requestEncrypted(
            opcode: opcode,
            data: request,
            expected: GBOpCode.propertyWriteResponse,
            expectedName: "PropertyWriteResponse",
            timeout: 5
        )
        let result = try Self.parsePropertyWriteResponse(body)
        log(
            .info,
            .business,
            "Property write decoded",
            "txid=\(result.txid) retCode=\(GBProtocolNames.businessRetCode(result.retCode)) failures=\(Self.describeBusinessEntries(result.failures))",
            direction: .local,
            opcode: GBOpCode.propertyWriteResponse,
            hex: body
        )
        return result
    }

    public func invokeAction(
        cid: UInt8,
        aid: UInt8,
        inputs: [UInt8: Data] = [:],
        validTime: UInt32? = nil
    ) async throws -> GBActionInvokeResult {
        let txid = Self.makeTxID()
        var nested = Data()
        if !inputs.isEmpty {
            let ordered = inputs.keys.sorted().map { (tag: $0, value: inputs[$0] ?? Data()) }
            nested = GBTLVItem.encodeNested(ordered)
        }
        let encodedLength: Data
        do {
            encodedLength = try GBVarLength.encode(nested.count)
        } catch {
            throw InspectorError.encoding("Action arguments too large: \(error)")
        }
        var request = Data([txid])
        if let validTime {
            request.appendLE(validTime)
        }
        request.append(cid)
        request.append(aid)
        request.append(encodedLength)
        request.append(nested)
        let opcode = validTime == nil ? GBOpCode.actionInvokeRequest : GBOpCode.timedActionInvokeRequest
        let body = try await requestEncrypted(
            opcode: opcode,
            data: request,
            expected: GBOpCode.actionInvokeResponse,
            expectedName: "ActionInvokeResponse",
            timeout: 8
        )
        let result = try Self.parseActionInvokeResponse(body)
        var outputText = "-"
        if !result.outputs.isEmpty {
            outputText = result.outputs.keys.sorted().map { "\($0):\(result.outputs[$0]?.hexString ?? "")" }.joined(separator: ",")
        }
        log(
            .info,
            .business,
            "Action invoke decoded",
            "txid=\(result.txid) retCode=\(GBProtocolNames.businessRetCode(result.retCode)) cid=\(result.cid.map(String.init) ?? "-") aid=\(result.aid.map(String.init) ?? "-") feedback=\(result.feedback.map { "\($0) \(GBProtocolNames.feedback($0))" } ?? "-") outputs=[\(outputText)]",
            direction: .local,
            opcode: GBOpCode.actionInvokeResponse,
            hex: body
        )
        return result
    }

    // MARK: ACL

    public func queryACL(mode: UInt8 = 2) async throws -> [GBACLRecordInfo] {
        guard mode == 1 || mode == 2 else {
            throw InspectorError.encoding("ACL query mode must be 1 or 2")
        }
        let body = try await requestEncrypted(
            opcode: GBOpCode.assocQueryRequest,
            data: Data([mode]),
            expected: GBOpCode.assocQueryResponse,
            expectedName: "AssocQueryResponse",
            timeout: 5
        )
        let records = try Self.parseACLQueryResponse(body, mode: mode)
        log(
            .info,
            .acl,
            "ACL query decoded",
            "mode=\(mode) records=\(records.count) " + records.map { "ltkID=\($0.ltkID.hexString) permission=\(GBProtocolNames.permission($0.permission)) unitName=\($0.unitName)" }.joined(separator: "; "),
            direction: .local,
            opcode: GBOpCode.assocQueryResponse,
            hex: body
        )
        return records
    }

    public func deleteACL(ltkIDs: [Data]) async throws -> [GBACLDeleteResult] {
        guard !ltkIDs.isEmpty, ltkIDs.count <= 255 else {
            throw InspectorError.encoding("ACL delete requires 1...255 LTKIDs")
        }
        for id in ltkIDs where id.count != 4 {
            throw InspectorError.encoding("LTKID must be 4 bytes")
        }
        var request = Data([UInt8(ltkIDs.count)])
        for id in ltkIDs {
            request.append(id)
        }
        let body = try await requestEncrypted(
            opcode: GBOpCode.assocDeleteRequest,
            data: request,
            expected: GBOpCode.assocDeleteResponse,
            expectedName: "AssocDeleteResponse",
            timeout: 5
        )
        let results = try Self.parseACLDeleteResponse(body)
        log(
            .info,
            .acl,
            "ACL delete decoded",
            results.map { "ltkID=\($0.ltkID.hexString) result=\($0.success ? "OK" : "FAIL")" }.joined(separator: "; "),
            direction: .local,
            opcode: GBOpCode.assocDeleteResponse,
            hex: body
        )
        return results
    }

    /// Injects a datagram into the controller. Used by tests with a synthetic
    /// link; the production path receives datagrams from `GBUDPTransport`.
    public func handleDatagram(_ data: Data, from peer: GBPeer) {
        queue.async { [weak self] in
            guard let self, self.transport != nil else { return }
            self.receiveDatagramLocked(data, from: peer)
        }
    }

    // MARK: Connection internals (queue)

    private func beginConnectLocked(
        host: String,
        port: UInt16,
        did: Data?,
        continuation: CheckedContinuation<Void, Error>
    ) {
        if let previous = connectContinuation {
            connectContinuation = nil
            connectingToken = nil
            previous.resume(throwing: InspectorError.cancelled)
        }
        teardownLocked(failWaitersWith: .cancelled)
        deviceDIDData = did
        peer = GBPeer(host: host, port: port)
        let token = UUID()
        connectingToken = token
        connectContinuation = continuation
        log(
            .info,
            .system,
            "Connect requested",
            "peer=\(host):\(port) deviceDID=\(did?.hexString ?? "(unknown)") controllerDID=\(controllerDIDData.hexString) transportMode=\(customSendDatagram == nil ? "UDP" : "injected")",
            direction: .local
        )
        notifyStateChangeLocked()

        if customSendDatagram != nil {
            localPortValue = 0
            createTransportLocked()
            startTimerLocked()
            transport?.initiateSync()
        } else {
            let udp = GBUDPTransport(port: 0, queue: queue)
            self.udp = udp
            udp.onDatagram = { [weak self] data, from in
                self?.receiveDatagramLocked(data, from: from)
            }
            udp.onStateChange = { [weak self] state in
                self?.handleUDPStateLocked(state)
            }
            do {
                try udp.start()
            } catch {
                log(.error, .system, "UDP listener failed to start", "\(error)")
                finishConnectLocked(.failure(InspectorError.syncFailed("UDP listener: \(error)")))
                return
            }
        }

        queue.asyncAfter(deadline: .now() + connectTimeout) { [weak self] in
            guard let self, self.connectingToken == token, self.connectContinuation != nil else { return }
            self.log(.error, .system, "Transport sync timed out", "peer=\(host):\(port) timeout=\(self.connectTimeout)s")
            self.finishConnectLocked(.failure(InspectorError.timeout("transport sync")))
        }
    }

    private func beginConnectBLELocked(
        identifier: String,
        attMTU: UInt16,
        did: Data?,
        send: @escaping (Data) -> Void,
        continuation: CheckedContinuation<Void, Error>
    ) {
        if let previous = connectContinuation {
            connectContinuation = nil
            connectingToken = nil
            previous.resume(throwing: InspectorError.cancelled)
        }
        teardownLocked(failWaitersWith: .cancelled)
        deviceDIDData = did
        peer = GBPeer(bleIdentifier: identifier)
        let effectiveMTU = GBStackConstants.bleEffectiveAttMTU(attMTU)
        let mss = GBStackConstants.bleMSS(forAttMTU: attMTU)
        bleLink = BLELink(identifier: identifier, attMTU: attMTU, send: send)
        let token = UUID()
        connectingToken = token
        connectContinuation = continuation
        log(
            .info,
            .system,
            "Connect requested",
            "peer=\(identifier) deviceDID=\(did?.hexString ?? "(unknown)") controllerDID=\(controllerDIDData.hexString) transportMode=BLE attMTU=\(effectiveMTU) mss=\(mss)",
            direction: .local
        )
        notifyStateChangeLocked()
        localPortValue = nil
        createTransportLocked(mssOverride: mss)
        startTimerLocked()
        transport?.initiateSync()

        queue.asyncAfter(deadline: .now() + connectTimeout) { [weak self] in
            guard let self, self.connectingToken == token, self.connectContinuation != nil else { return }
            self.log(.error, .system, "BLE transport sync timed out", "peer=\(identifier) timeout=\(self.connectTimeout)s")
            self.finishConnectLocked(.failure(InspectorError.timeout("BLE transport sync")))
        }
    }

    private func handleUDPStateLocked(_ state: GBUDPTransport.State) {
        switch state {
        case .idle:
            log(.debug, .system, "UDP listener idle")
        case .listening(let port):
            localPortValue = port
            log(.info, .system, "UDP listener ready", "localPort=\(port) peer=\(peer?.description ?? "-")")
            if transport == nil {
                createTransportLocked()
                startTimerLocked()
                transport?.initiateSync()
            }
        case .failed(let reason):
            log(.error, .system, "UDP listener failed", reason)
            if connectContinuation != nil {
                finishConnectLocked(.failure(InspectorError.syncFailed("UDP listener failed: \(reason)")))
            }
        }
    }

    private func createTransportLocked(mssOverride: Int? = nil) {
        var configuration = transportConfiguration
        if let mssOverride {
            configuration.mss = max(1, mssOverride)
        }
        let transport = GBReliableTransport(
            configuration: configuration,
            clock: { ProcessInfo.processInfo.systemUptime },
            sendRaw: { [weak self] data in
                self?.transmitRawLocked(data)
            }
        )
        transport.onMessage = { [weak self] message in
            self?.handleSessionMessageLocked(message)
        }
        transport.onEvent = { [weak self] event in
            self?.handleTransportEventLocked(event)
        }
        self.transport = transport
        log(
            .info,
            .transport,
            "Reliable transport created",
            "mss=\(configuration.mss) txWindow=\(configuration.txWindow) maxRxBuf=\(configuration.maxRxBuf) initialRTO=\(configuration.initialRetransmitTimeout)s delayedAck=\(configuration.delayedAckInterval)s maxRetransmits=\(configuration.maxRetransmits)"
        )
    }

    private func startTimerLocked() {
        timer?.cancel()
        let source = DispatchSource.makeTimerSource(queue: queue)
        source.schedule(deadline: .now() + 0.02, repeating: 0.02, leeway: .milliseconds(5))
        source.setEventHandler { [weak self] in
            self?.transport?.tick()
        }
        source.resume()
        timer = source
    }

    /// Tears down transports and per-connection state. Never touches
    /// `connectContinuation`; callers resolve it explicitly.
    private func teardownLocked(failWaitersWith error: InspectorError) {
        timer?.cancel()
        timer = nil
        udp?.onDatagram = nil
        udp?.onStateChange = nil
        udp?.stop()
        udp = nil
        transport?.onMessage = nil
        transport?.onEvent = nil
        transport = nil
        localPortValue = nil
        bleLink = nil
        peer = nil
        cipher = nil
        sessionInfo = nil
        netConfigResultBuffer = nil
        txMsgID = 1
        rxMsgID = 0
        hasAssociated = false
        deviceDIDData = nil
        storedLTK = nil
        storedLTKID = nil
        failAllWaitersLocked(error)
        if modelCollector != nil {
            failModelCollectorLocked(error, logFailure: false)
        }
    }

    private func finishConnectLocked(_ result: Result<Void, Error>) {
        guard let continuation = connectContinuation else { return }
        connectContinuation = nil
        connectingToken = nil
        switch result {
        case .success:
            log(
                .info,
                .system,
                "Connect succeeded",
                "peer=\(peer?.description ?? "-") localPort=\(localPortValue ?? 0) deviceDID=\(deviceDIDData?.hexString ?? "-")",
                direction: .local
            )
            continuation.resume()
            notifyStateChangeLocked()
        case .failure(let error):
            log(.error, .system, "Connect failed", error.localizedDescription, direction: .local)
            teardownLocked(failWaitersWith: .syncFailed(error.localizedDescription))
            continuation.resume(throwing: error)
            notifyStateChangeLocked()
        }
    }

    private func transmitRawLocked(_ data: Data) {
        guard let peer else { return }
        logTransportFrame(direction: .tx, data: data, peer: peer)
        if let bleLink {
            bleLink.send(data)
        } else if let customSendDatagram {
            customSendDatagram(data, peer)
        } else {
            udp?.send(data, to: peer)
        }
    }

    private func receiveDatagramLocked(_ data: Data, from sourcePeer: GBPeer) {
        guard transport != nil else {
            log(.debug, .transport, "Drop RX datagram (no transport)", "from=\(sourcePeer.description) bytes=\(data.count)", direction: .rx, peer: sourcePeer.description, hex: data)
            return
        }
        if let peer, peer != sourcePeer {
            log(.debug, .transport, "RX datagram from different endpoint", "configured=\(peer.description) received=\(sourcePeer.description)", direction: .rx, peer: sourcePeer.description)
        }
        logTransportFrame(direction: .rx, data: data, peer: sourcePeer)
        let frame: GBTransportFrame
        do {
            frame = try GBTransportFrame.decode(data)
        } catch {
            log(.error, .transport, "Transport frame decode failed", "from=\(sourcePeer.description) error=\(error)", direction: .rx, peer: sourcePeer.description, hex: data)
            return
        }
        transport?.receive(frame)
    }

    private func logTransportFrame(direction: InspectorLogDirection, data: Data, peer: GBPeer) {
        let descriptor: String
        let level: InspectorLogLevel
        do {
            let frame = try GBTransportFrame.decode(data)
            descriptor = GBProtocolNames.transportFrameDescription(frame)
            if frame.flag.isReliable {
                let type = GBReliableFrameType(rawValue: frame.flag.type)
                level = (type == .ack) ? .debug : .info
            } else {
                let type = GBUnreliableFrameType(rawValue: frame.flag.type)
                switch type {
                case .syncRequest, .syncResponse, .syncConfirm: level = .info
                default: level = .debug
                }
            }
        } catch {
            descriptor = "undecodable transport frame: \(error)"
            level = .warning
        }
        let prefix = direction == .tx ? "TX" : "RX"
        log(
            level,
            .transport,
            "\(prefix) \(peer.isBLE ? "BLE frame" : "datagram")",
            "\(descriptor) bytes=\(data.count)",
            direction: direction,
            peer: peer.description,
            hex: data
        )
    }

    private func handleTransportEventLocked(_ event: GBTransportEvent) {
        switch event {
        case .syncCompleted:
            let stats = transport?.snapshot
            log(
                .info,
                .transport,
                "Transport sync completed",
                "peer=\(peer?.description ?? "-") txNext=\(stats?.txNext ?? 0) rxNext=\(stats?.rxNext ?? 0) peerWindow=\(stats?.peerWindow ?? 0) peerMaxRxBuf=\(stats?.peerMaxRxBuf ?? 0)",
                direction: .local
            )
            if connectContinuation != nil {
                finishConnectLocked(.success(()))
            } else {
                notifyStateChangeLocked()
            }
        case .result(let code, let detail):
            let level: InspectorLogLevel = code == .retryExceeded || code == .exceedMaxSize ? .warning : .debug
            log(level, .transport, "Transport result", "code=\(code) detail=\(detail)", direction: .local)
            if code == .retryExceeded, connectContinuation != nil {
                finishConnectLocked(.failure(InspectorError.syncFailed(detail)))
            }
        case .reassemblyTimedOut:
            log(.warning, .transport, "Reassembly timed out", "partial message discarded", direction: .local)
        }
    }

    // MARK: Sending

    private func sendPlainLocked(opcode: UInt8, data: Data) throws {
        guard let transport, transport.snapshot.isSynced else {
            throw InspectorError.notConnected
        }
        let payload = Data([opcode]) + data
        let frame = GBSessionFrame(flag: [], payload: payload)
        let wire: Data
        do {
            wire = try GBSessionCodec.encodePlain(frame)
        } catch {
            log(.error, .session, "Plain session encode failed", "\(error)", direction: .tx, opcode: opcode)
            throw InspectorError.encoding("Session encode failed: \(error)")
        }
        let endpoint = peer?.description
        log(
            .info,
            Self.category(for: opcode),
            "TX \(GBProtocolNames.opcode(opcode))",
            "plaintext payload=\(data.count) B",
            direction: .tx,
            opcode: opcode,
            peer: endpoint,
            hex: payload
        )
        log(
            .info,
            .session,
            "TX plaintext session frame",
            GBProtocolNames.sessionFrameDescription(frame),
            direction: .tx,
            opcode: opcode,
            peer: endpoint,
            hex: wire
        )
        do {
            try transport.sendReliable(wire)
        } catch {
            log(.error, .transport, "Reliable send failed", "opcode=\(GBProtocolNames.opcode(opcode)) error=\(error)", direction: .tx, opcode: opcode, peer: endpoint)
            throw InspectorError.encoding("Send failed: \(error)")
        }
    }

    private func sendEncryptedLocked(opcode: UInt8, data: Data) throws {
        guard let transport, transport.snapshot.isSynced else {
            throw InspectorError.notConnected
        }
        guard let cipher else {
            throw InspectorError.sessionNotEstablished
        }
        guard let deviceDID = deviceDIDData, deviceDID.count == 11 else {
            throw InspectorError.deviceDIDMissing
        }
        let controllerDID = controllerDIDData
        let payload = Data([opcode]) + data
        let msgID = txMsgID
        let flag: GBSessionFlag = [.hasSrcDID, .hasDstDID]
        let wire: Data
        do {
            wire = try cipher.seal(
                plaintext: payload,
                msgID: msgID,
                flag: flag,
                srcDID: controllerDID,
                dstDID: deviceDID
            )
        } catch {
            log(.error, .session, "Encrypted seal failed", "opcode=\(GBProtocolNames.opcode(opcode)) msgID=\(msgID) error=\(error)", direction: .tx, opcode: opcode)
            throw InspectorError.crypto("Session seal failed: \(error)")
        }
        txMsgID = msgID &+ 1
        let endpoint = peer?.description
        let actualFlagRaw = flag.union(.encrypted).rawValue
        let nonce = GBSessionCipher.nonce(
            direction: cipher.localDirection,
            sessionFlag: actualFlagRaw,
            sessionID: cipher.peerSessionID,
            msgID: msgID
        )
        log(
            .info,
            Self.category(for: opcode),
            "TX \(GBProtocolNames.opcode(opcode))",
            "encrypted session payload=\(data.count) B txMsgID=\(msgID)",
            direction: .tx,
            opcode: opcode,
            peer: endpoint,
            hex: payload
        )
        log(
            .info,
            .session,
            "TX encrypted session frame",
            "flag=0x\(String(format: "%02X", actualFlagRaw))[ENC|SRC|DST] sessionID=\(cipher.peerSessionID)(0x\(String(format: "%04X", cipher.peerSessionID))) msgID=\(msgID) direction=\(cipher.localDirection) nonce=\(nonce.hexString) srcDID=\(controllerDID.hexString) dstDID=\(deviceDID.hexString) plaintext=\(payload.count) B wire=\(wire.count) B",
            direction: .tx,
            opcode: opcode,
            peer: endpoint,
            hex: wire
        )
        do {
            try transport.sendReliable(wire)
        } catch {
            log(.error, .transport, "Reliable send failed", "opcode=\(GBProtocolNames.opcode(opcode)) msgID=\(msgID) error=\(error)", direction: .tx, opcode: opcode, peer: endpoint)
            throw InspectorError.encoding("Send failed: \(error)")
        }
    }

    // MARK: Receiving (queue)

    private func handleSessionMessageLocked(_ message: Data) {
        guard let endpoint = peer?.description else { return }
        guard let first = message.first else {
            log(.warning, .session, "Drop empty session message", "peer=\(endpoint)", direction: .rx, peer: endpoint)
            return
        }
        let flag = GBSessionFlag(rawValue: first)
        if flag.contains(.encrypted) {
            let envelopeText: String
            let envelope: GBSessionCodec.EncryptedEnvelope?
            do {
                let parsed = try GBSessionCodec.parseEncryptedEnvelope(message)
                envelope = parsed
                envelopeText = "flag=0x\(String(format: "%02X", parsed.flag.rawValue)) sessionID=\(parsed.sessionID)(0x\(String(format: "%04X", parsed.sessionID))) header=\(parsed.messageHeader.hexString) ciphertextAndMIC=\(parsed.ciphertextAndMIC.count) B wire=\(message.count) B"
            } catch {
                envelope = nil
                envelopeText = "envelope parse failed: \(error)"
            }
            guard let cipher else {
                log(.warning, .session, "Drop encrypted frame: no active session", envelopeText, direction: .rx, peer: endpoint, hex: message)
                return
            }
            do {
                let frame = try cipher.open(message)
                let msgID = frame.msgID ?? 0
                guard msgID > rxMsgID else {
                    log(.warning, .session, "Drop frame with stale/replayed MsgID", "msgID=\(msgID) lastRxMsgID=\(rxMsgID) \(envelopeText)", direction: .rx, peer: endpoint, hex: message)
                    return
                }
                rxMsgID = msgID
                let opcode = frame.payload.first
                log(
                    .info,
                    .session,
                    "RX encrypted session frame",
                    "flag=0x\(String(format: "%02X", frame.flag.rawValue)) sessionID=\(frame.sessionID ?? envelope?.sessionID ?? 0) msgID=\(msgID) direction=\(cipher.peerDirection) srcDID=\(frame.srcDID?.hexString ?? "-") dstDID=\(frame.dstDID?.hexString ?? "-") wire=\(message.count) B decryptedPayload=\(frame.payload.count) B [\(opcode.map(GBProtocolNames.opcode) ?? "empty")]",
                    direction: .rx,
                    opcode: opcode,
                    peer: endpoint,
                    hex: message
                )
                dispatchPayloadLocked(frame.payload, from: endpoint)
            } catch {
                log(.error, .session, "Encrypted frame open failed", "error=\(error) \(envelopeText)", direction: .rx, peer: endpoint, hex: message)
            }
            return
        }

        do {
            let frame = try GBSessionCodec.decodePlain(message)
            let opcode = frame.payload.first
            log(
                .info,
                .session,
                "RX plaintext session frame",
                GBProtocolNames.sessionFrameDescription(frame),
                direction: .rx,
                opcode: opcode,
                peer: endpoint,
                hex: message
            )
            dispatchPayloadLocked(frame.payload, from: endpoint)
        } catch {
            log(.error, .session, "Plain session frame decode failed", "error=\(error) wire=\(message.count) B", direction: .rx, peer: endpoint, hex: message)
        }
    }

    private func dispatchPayloadLocked(_ payload: Data, from endpoint: String) {
        guard let opcode = payload.first else {
            log(.warning, .session, "Drop session frame with empty payload", "peer=\(endpoint)", direction: .rx, peer: endpoint)
            return
        }
        let body = payload.count > 1 ? Data(payload.dropFirst()) : Data()
        log(
            .info,
            Self.category(for: opcode),
            "RX \(GBProtocolNames.opcode(opcode))",
            Self.describePayload(opcode: opcode, body: body),
            direction: .rx,
            opcode: opcode,
            peer: endpoint,
            hex: payload
        )

        if opcode == GBOpCode.localModelResponse, modelCollector != nil {
            handleModelSegmentLocked(body)
            return
        }

        if opcode == GBOpCode.unsupported {
            if let original = body.first,
               let index = waiters.firstIndex(where: { $0.requestOpcode == original }) {
                let waiter = waiters.remove(at: index)
                log(.warning, .system, "Device rejected unsupported opcode", "\(GBProtocolNames.opcode(original))", direction: .rx, opcode: original, peer: endpoint)
                waiter.resume(.failure(InspectorError.unsupportedOpcode(original)))
                return
            }
            log(.warning, .business, "Unsupported opcode response", "original=\(body.first.map(GBProtocolNames.shortOpcode) ?? "-")", direction: .rx, opcode: opcode, peer: endpoint)
            return
        }

        if let index = waiters.firstIndex(where: { $0.expectedOpcode == opcode }) {
            let waiter = waiters.remove(at: index)
            waiter.resume(.success(body))
            return
        }

        switch opcode {
        case GBOpCode.propertyReport:
            handlePropertyReportLocked(body)
        case GBOpCode.eventReport:
            handleEventReportLocked(body)
        case GBOpCode.assocDeleteNotify:
            handleACLDeleteNotifyLocked(body)
        case GBOpCode.sessionClose:
            let reason = body.first ?? 0
            log(.warning, .session, "Device closed session", "reason=\(reason)", direction: .rx, opcode: opcode, peer: endpoint)
            clearSessionLocked(reason: "device sent SessionClose (reason \(reason))")
            notifyStateChangeLocked()
            onSessionClosed?(reason)
        case GBOpCode.heartbeat:
            log(.debug, .session, "Heartbeat acknowledged/echoed by device", "\(body.count) B", direction: .rx, opcode: opcode, peer: endpoint)
        case GBOpCode.netConfigResult:
            handleNetConfigResultLocked(body, endpoint: endpoint)
        default:
            log(.warning, .system, "Unhandled response/notification", "\(GBProtocolNames.opcode(opcode)) \(body.count) B", direction: .rx, opcode: opcode, peer: endpoint, hex: body)
        }
    }

    private func handleNetConfigResultLocked(_ body: Data, endpoint: String) {
        do {
            let result = try GBNetConfigResult.decode(body)
            netConfigResultBuffer = result
            log(
                result.isSuccess ? .info : .warning,
                .business,
                "NetConfigResult received",
                "StatusCode=\(result.statusCode) \(GBProtocolNames.netConfigRetCode(result.statusCode))",
                direction: .rx,
                opcode: GBOpCode.netConfigResult,
                peer: endpoint,
                hex: body
            )
        } catch {
            log(
                .warning,
                .business,
                "NetConfigResult parse failed",
                "\(error)",
                direction: .rx,
                opcode: GBOpCode.netConfigResult,
                peer: endpoint,
                hex: body
            )
        }
    }

    private func handlePropertyReportLocked(_ body: Data) {
        do {
            let entries = try GBBusinessValue.parseEntries(body)
            let received = GBPropertyReport(entries: entries, receivedAt: Date())
            log(
                .info,
                .business,
                "PropertyReport parsed",
                Self.describeBusinessEntries(entries),
                direction: .local,
                opcode: GBOpCode.propertyReport
            )
            onPropertyReport?(received)
        } catch {
            log(.error, .business, "PropertyReport parse failed", "error=\(error)", direction: .rx, opcode: GBOpCode.propertyReport, hex: body)
        }
    }

    private func handleEventReportLocked(_ body: Data) {
        do {
            let outer = try GBBusinessValue.parseEntries(body)
            for item in outer {
                guard let value = item.value else { continue }
                let nested = try GBTLVItem.decodeNested(value)
                let arguments = nested.map { GBBusinessEntry(tag: UInt16($0.tag), kind: .value($0.value)) }
                let report = GBEventReport(tag: item.tag, arguments: arguments, receivedAt: Date())
                log(
                    .info,
                    .business,
                    "EventReport parsed",
                    "cid=\(report.tag >> 8) eid=\(report.tag & 0xFF) args=\(Self.describeBusinessEntries(arguments))",
                    direction: .local,
                    opcode: GBOpCode.eventReport
                )
                onEventReport?(report)
            }
        } catch {
            log(.error, .business, "EventReport parse failed", "error=\(error)", direction: .rx, opcode: GBOpCode.eventReport, hex: body)
        }
    }

    private func handleACLDeleteNotifyLocked(_ body: Data) {
        guard body.count >= 11 else {
            log(.warning, .acl, "AssocDeleteNotify too short", "\(body.count) B", direction: .rx, opcode: GBOpCode.assocDeleteNotify, hex: body)
            return
        }
        let unitID = Data(body.prefix(11))
        let nameData = Data(body.dropFirst(11).prefix(16))
        let trimmed = nameData.prefix(while: { $0 != 0 })
        let name = String(data: trimmed, encoding: .utf8) ?? ""
        let notification = GBACLDeleteNotification(unitID: unitID, unitName: name, receivedAt: Date())
        log(
            .warning,
            .acl,
            "AssocDeleteNotify received",
            "unitID=\(unitID.hexString) unitName=\(name) body=\(body.count) B — clearing controller session",
            direction: .rx,
            opcode: GBOpCode.assocDeleteNotify,
            peer: peer?.description,
            hex: body
        )
        clearSessionLocked(reason: "device sent AssocDeleteNotify")
        hasAssociated = false
        notifyStateChangeLocked()
        onACLDeleteNotification?(notification)
    }

    private func clearSessionLocked(reason: String) {
        guard cipher != nil || sessionInfo != nil else { return }
        cipher = nil
        sessionInfo = nil
        txMsgID = 1
        rxMsgID = 0
        log(.info, .session, "Session cleared", reason, direction: .local)
    }

    // MARK: Model transfer (queue)

    private func handleModelSegmentLocked(_ body: Data) {
        guard let collector = modelCollector else { return }
        if body.count == 1, body[0] != 0 {
            log(.warning, .model, "Model query error response", "code=\(body[0]) \(GBProtocolNames.modelQueryRetCode(body[0]))", direction: .rx, opcode: GBOpCode.localModelResponse)
            failModelCollectorLocked(InspectorError.modelQuery(code: body[0]), logFailure: false)
            return
        }
        do {
            var reader = ByteReader(body)
            let retCode = try reader.readUInt8()
            guard retCode == 0 else {
                failModelCollectorLocked(InspectorError.modelQuery(code: retCode), logFailure: false)
                return
            }
            let isFirstSegment = collector.sha256 == nil
            var storageType = collector.storageType
            var sha: Data?
            if isFirstSegment {
                storageType = try reader.readUInt8()
                sha = try reader.readBytes(32)
            }
            let jobID = try reader.readUInt32LE()
            let totalSize = try reader.readUInt32LE()
            let offset = try reader.readUInt32LE()
            let segmentLength = Int(try reader.readUInt16LE())
            let segmentData = try reader.readBytes(segmentLength)
            guard reader.isAtEnd else {
                throw InspectorError.invalidResponse("Model segment has \(reader.remaining) trailing bytes")
            }
            guard jobID == collector.jobID else {
                log(.warning, .model, "Ignoring model segment for another JobID", "expected=\(collector.jobID) got=\(jobID)", direction: .rx, opcode: GBOpCode.localModelResponse)
                return
            }
            if let existingTotal = collector.totalSize, existingTotal != Int(totalSize) {
                throw InspectorError.modelTransfer("Total size changed from \(existingTotal) to \(totalSize)")
            }
            guard Int(offset) == collector.data.count else {
                throw InspectorError.modelTransfer("Unexpected segment offset \(offset), expected \(collector.data.count)")
            }
            guard segmentData.count > 0 || totalSize == 0 else {
                throw InspectorError.modelTransfer("Empty model segment before transfer completion")
            }
            if isFirstSegment {
                collector.storageType = storageType
                collector.sha256 = sha
            }
            collector.totalSize = Int(totalSize)
            collector.data.append(segmentData)
            log(
                isFirstSegment ? .info : .debug,
                .model,
                "RX model segment",
                "jobID=\(jobID) storage=\(GBProtocolNames.storageType(storageType)) offset=\(offset) segment=\(segmentLength) B received=\(collector.data.count)/\(totalSize) B" + (sha.map { " sha256=\($0.hexString)" } ?? ""),
                direction: .rx,
                opcode: GBOpCode.localModelResponse
            )
            if collector.data.count > Int(totalSize) {
                throw InspectorError.modelTransfer("Received \(collector.data.count) B, exceeding total \(totalSize) B")
            }
            guard collector.data.count == Int(totalSize) else { return }

            let expectedSHA = collector.sha256 ?? Data()
            let actualSHA = GBCrypto.sha256(collector.data)
            guard actualSHA == expectedSHA else {
                throw InspectorError.modelTransfer(
                    "SHA-256 mismatch: expected \(expectedSHA.hexString), got \(actualSHA.hexString)"
                )
            }
            log(
                .info,
                .model,
                "Local model transfer complete",
                "jobID=\(jobID) total=\(collector.data.count) B sha256=\(actualSHA.hexString) elapsed=\(Self.formatDuration(collector.elapsed))",
                direction: .local
            )
            var model: GBRemoteModel?
            var parseError: String?
            do {
                let parsed = try GBRemoteModelParser.parse(collector.data)
                model = parsed
                log(
                    .info,
                    .model,
                    "Remote model parsed",
                    "modelID=\(parsed.modelIDHex) services=\(parsed.services.count) properties=\(parsed.allProperties.count) actions=\(parsed.services.reduce(0) { $0 + $1.actions.count }) events=\(parsed.services.reduce(0) { $0 + $1.events.count }) description=\(parsed.description)"
                )
            } catch {
                parseError = "\(error)"
                log(.warning, .model, "Remote model CBOR parse failed", "\(error)", direction: .local, hex: collector.data)
            }
            let result = GBModelQueryResult(
                jobID: jobID,
                storageType: storageType,
                sha256: expectedSHA,
                data: collector.data,
                model: model,
                parseError: parseError,
                elapsed: collector.elapsed
            )
            let finished = modelCollector
            modelCollector = nil
            finished?.resume(.success(result))
        } catch let error as InspectorError {
            failModelCollectorLocked(error, logFailure: true)
        } catch {
            failModelCollectorLocked(.invalidResponse("Model segment parse failed: \(error)"), logFailure: true)
        }
    }

    private func failModelCollectorLocked(_ error: InspectorError, logFailure: Bool) {
        guard let collector = modelCollector else { return }
        modelCollector = nil
        if logFailure {
            log(.error, .model, "Local model query failed", error.description, direction: .local, opcode: GBOpCode.localModelRequest)
        }
        collector.resume(.failure(error))
    }

    // MARK: Request / waiter plumbing

    private func requestPlain(
        opcode: UInt8,
        data: Data,
        expected: UInt8,
        expectedName: String,
        timeout: TimeInterval = 5
    ) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            queue.async { [weak self] in
                guard let self else {
                    continuation.resume(throwing: InspectorError.cancelled)
                    return
                }
                let waiter = self.addWaiterLocked(
                    requestOpcode: opcode,
                    expectedOpcode: expected,
                    expectedName: expectedName,
                    timeout: timeout,
                    continuation: continuation
                )
                do {
                    try self.sendPlainLocked(opcode: opcode, data: data)
                } catch {
                    self.cancelWaiterLocked(waiter, error: error)
                }
            }
        }
    }

    private func requestEncrypted(
        opcode: UInt8,
        data: Data,
        expected: UInt8,
        expectedName: String,
        timeout: TimeInterval = 5
    ) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            queue.async { [weak self] in
                guard let self else {
                    continuation.resume(throwing: InspectorError.cancelled)
                    return
                }
                let waiter = self.addWaiterLocked(
                    requestOpcode: opcode,
                    expectedOpcode: expected,
                    expectedName: expectedName,
                    timeout: timeout,
                    continuation: continuation
                )
                do {
                    try self.sendEncryptedLocked(opcode: opcode, data: data)
                } catch {
                    self.cancelWaiterLocked(waiter, error: error)
                }
            }
        }
    }

    private func addWaiterLocked(
        requestOpcode: UInt8,
        expectedOpcode: UInt8,
        expectedName: String,
        timeout: TimeInterval,
        continuation: CheckedContinuation<Data, Error>
    ) -> Waiter {
        let waiter = Waiter(
            requestOpcode: requestOpcode,
            expectedOpcode: expectedOpcode,
            expectedName: expectedName,
            continuation: continuation
        )
        waiters.append(waiter)
        let id = waiter.id
        let endpoint = peer?.description
        queue.asyncAfter(deadline: .now() + timeout) { [weak self] in
            guard let self else { return }
            guard let index = self.waiters.firstIndex(where: { $0.id == id }) else { return }
            let timedOut = self.waiters.remove(at: index)
            self.log(
                .warning,
                .system,
                "Request timed out",
                "expected=\(GBProtocolNames.opcode(expectedOpcode)) after \(timeout)s",
                direction: .local,
                opcode: requestOpcode,
                peer: endpoint
            )
            timedOut.resume(.failure(InspectorError.timeout(expectedName)))
        }
        return waiter
    }

    private func cancelWaiterLocked(_ waiter: Waiter, error: Error) {
        if let index = waiters.firstIndex(where: { $0.id == waiter.id }) {
            waiters.remove(at: index)
            waiter.resume(.failure(error))
        }
    }

    private func failAllWaitersLocked(_ error: InspectorError) {
        guard !waiters.isEmpty else { return }
        let pending = waiters
        waiters.removeAll()
        for waiter in pending {
            waiter.resume(.failure(error))
        }
    }

    // MARK: State snapshot / notifications

    private func makeStateLocked() -> InspectorConnectionState {
        if connectingToken != nil { return .connecting }
        if cipher != nil { return .sessionActive }
        if hasAssociated { return .associated }
        if let transport, transport.snapshot.isSynced { return .synced }
        return .idle
    }

    private func makeSnapshotLocked() -> GBInspectorSnapshot {
        var currentSession = sessionInfo
        if var session = currentSession {
            session.txMsgID = txMsgID
            session.rxMsgID = rxMsgID
            currentSession = session
        }
        return GBInspectorSnapshot(
            state: makeStateLocked(),
            peer: peer?.description,
            localPort: localPortValue,
            transportStats: transport?.snapshot,
            deviceDIDHex: deviceDIDData?.hexString,
            controllerDIDHex: controllerDIDData.hexString,
            session: currentSession,
            ltkHex: storedLTK?.hexString,
            ltkIDHex: storedLTKID?.hexString,
            transportKind: bleLink != nil ? .ble : .udp,
            bleIdentifier: bleLink?.identifier,
            attMTU: bleLink.map { GBStackConstants.bleEffectiveAttMTU($0.attMTU) },
            mss: transport?.configuration.mss
        )
    }

    private func notifyStateChangeLocked() {
        let state = makeStateLocked()
        onConnectionStateChange?(state)
    }

    // MARK: Parsing helpers

    private struct PBKDFParameters {
        let responderRandom: Data
        let iterations: Int
        let salt: Data
    }

    private static func parsePBKDFResponse(
        _ response: Data,
        expectedInitRandom: Data,
        source: GBPasscodeSource
    ) throws -> PBKDFParameters {
        guard !response.isEmpty else {
            throw InspectorError.invalidResponse("Empty PBKDFParamResp")
        }
        guard response[0] == 0 else {
            throw InspectorError.association(code: response[0])
        }
        var reader = ByteReader(response)
        _ = try reader.readUInt8()
        let echoedInit = try reader.readBytes(32)
        guard echoedInit == expectedInitRandom else {
            throw InspectorError.invalidResponse("PBKDFParamResp initRandom echo mismatch")
        }
        let responderRandom = try reader.readBytes(32)
        let rawIterations = try reader.readUInt32LE()
        guard rawIterations <= UInt32(Int32.max) else {
            throw InspectorError.invalidResponse("PBKDF iterations \(rawIterations) is unreasonable")
        }
        let iterations = Int(rawIterations)
        let salt: Data
        if !reader.isAtEnd {
            let saltLength = Int(try reader.readUInt8())
            salt = try reader.readBytes(saltLength)
            guard reader.isAtEnd else {
                throw InspectorError.invalidResponse("PBKDFParamResp has \(reader.remaining) trailing bytes")
            }
        } else if source == .noOOB {
            salt = GBPAKE.noOOBSalt
        } else {
            throw InspectorError.invalidResponse("PBKDFParamResp missing salt/iterations")
        }
        return PBKDFParameters(responderRandom: responderRandom, iterations: iterations, salt: salt)
    }

    private static func parseProductInfo(_ body: Data) throws -> GBProductInfo {
        guard !body.isEmpty else {
            throw InspectorError.invalidResponse("Empty ProductInfo response")
        }
        guard body[0] == 0 else {
            throw InspectorError.productInfo(code: body[0])
        }
        do {
            var reader = ByteReader(body)
            _ = try reader.readUInt8()
            let modelLength = Int(try reader.readUInt8())
            let modelID = try reader.readBytes(modelLength)
            let categoryCode = try reader.readBytes(3)
            let heartbeatPeriod = try reader.readUInt32LE()
            let storageType = try reader.readUInt8()
            let feature = try reader.readUInt8()
            let queryLength = Int(try reader.readUInt8())
            let queryData = try reader.readBytes(queryLength)
            guard reader.isAtEnd else {
                throw InspectorError.invalidResponse("ProductInfo has \(reader.remaining) trailing bytes")
            }
            let queryID = String(data: queryData, encoding: .utf8) ?? ""
            return GBProductInfo(
                modelID: modelID,
                categoryCode: categoryCode,
                heartbeatPeriod: heartbeatPeriod,
                modelStorageType: storageType,
                feature: feature,
                productInfoQueryID: queryID
            )
        } catch let error as InspectorError {
            throw error
        } catch {
            throw InspectorError.invalidResponse("ProductInfo parse failed: \(error)")
        }
    }

    private static func parsePropertyReadResponse(_ body: Data) throws -> GBPropertyReadResult {
        guard body.count >= 2 else {
            throw InspectorError.invalidResponse("PropertyReadResponse too short (\(body.count) B)")
        }
        let txid = body[0]
        let retCode = body[1]
        let entries: [GBBusinessEntry]
        do {
            entries = try GBBusinessValue.parseEntries(Data(body.dropFirst(2)))
        } catch {
            throw InspectorError.invalidResponse("PropertyReadResponse entries: \(error)")
        }
        return GBPropertyReadResult(txid: txid, retCode: retCode, entries: entries)
    }

    private static func parsePropertyWriteResponse(_ body: Data) throws -> GBPropertyWriteResult {
        guard body.count >= 2 else {
            throw InspectorError.invalidResponse("PropertyWriteResponse too short (\(body.count) B)")
        }
        let txid = body[0]
        let retCode = body[1]
        let failures: [GBBusinessEntry]
        do {
            failures = try GBBusinessValue.parseFailures(Data(body.dropFirst(2)))
        } catch {
            throw InspectorError.invalidResponse("PropertyWriteResponse failures: \(error)")
        }
        return GBPropertyWriteResult(txid: txid, retCode: retCode, failures: failures)
    }

    private static func parseActionInvokeResponse(_ body: Data) throws -> GBActionInvokeResult {
        guard body.count >= 2 else {
            throw InspectorError.invalidResponse("ActionInvokeResponse too short (\(body.count) B)")
        }
        let txid = body[0]
        let retCode = body[1]
        if body.count == 2 {
            // Timed request validation failure: only TxID + RetCode.
            return GBActionInvokeResult(txid: txid, retCode: retCode, cid: nil, aid: nil, feedback: nil, outputs: [:])
        }
        guard body.count >= 5 else {
            throw InspectorError.invalidResponse("ActionInvokeResponse truncated (\(body.count) B)")
        }
        let cid = body[2]
        let aid = body[3]
        let marker = body[4]
        if marker == 0x00 {
            guard body.count >= 7 else {
                throw InspectorError.invalidResponse("ActionInvokeResponse feedback missing")
            }
            guard body.count == 7 else {
                throw InspectorError.invalidResponse("ActionInvokeResponse feedback has \(body.count - 7) trailing bytes")
            }
            let feedback = UInt16(body[5]) | UInt16(body[6]) << 8
            return GBActionInvokeResult(
                txid: txid,
                retCode: retCode,
                cid: cid,
                aid: aid,
                feedback: feedback,
                outputs: [:]
            )
        }
        do {
            var reader = ByteReader(body, offset: 4)
            let length = try GBVarLength.decode(&reader)
            let nestedData = try reader.readBytes(length)
            guard reader.isAtEnd else {
                throw InspectorError.invalidResponse("ActionInvokeResponse has \(reader.remaining) trailing bytes")
            }
            let nested = try GBTLVItem.decodeNested(nestedData)
            var outputs: [UInt8: Data] = [:]
            for item in nested {
                outputs[item.tag] = item.value
            }
            return GBActionInvokeResult(
                txid: txid,
                retCode: retCode,
                cid: cid,
                aid: aid,
                feedback: nil,
                outputs: outputs
            )
        } catch let error as InspectorError {
            throw error
        } catch {
            throw InspectorError.invalidResponse("ActionInvokeResponse outputs: \(error)")
        }
    }

    private static func parseACLQueryResponse(_ body: Data, mode: UInt8) throws -> [GBACLRecordInfo] {
        guard !body.isEmpty else {
            throw InspectorError.invalidResponse("Empty AssocQueryResponse")
        }
        do {
            var reader = ByteReader(body)
            let count = Int(try reader.readUInt8())
            var records: [GBACLRecordInfo] = []
            for _ in 0..<count {
                if mode == 1 {
                    let ltkID = try reader.readBytes(4)
                    records.append(
                        GBACLRecordInfo(
                            cfgLTKID: Data(),
                            ltkID: ltkID,
                            permission: 0,
                            ctrID: Data(),
                            unitID: Data(),
                            unitName: ""
                        )
                    )
                } else {
                    let cfgLTKID = try reader.readBytes(4)
                    let ltkID = try reader.readBytes(4)
                    let permission = try reader.readUInt8()
                    let ctrID = try reader.readBytes(8)
                    let unitID = try reader.readBytes(11)
                    let nameData = try reader.readBytes(16)
                    let trimmed = nameData.prefix(while: { $0 != 0 })
                    let unitName = String(data: trimmed, encoding: .utf8) ?? ""
                    records.append(
                        GBACLRecordInfo(
                            cfgLTKID: cfgLTKID,
                            ltkID: ltkID,
                            permission: permission,
                            ctrID: ctrID,
                            unitID: unitID,
                            unitName: unitName
                        )
                    )
                }
            }
            guard reader.isAtEnd else {
                throw InspectorError.invalidResponse("AssocQueryResponse has \(reader.remaining) trailing bytes")
            }
            return records
        } catch let error as InspectorError {
            throw error
        } catch {
            throw InspectorError.invalidResponse("AssocQueryResponse parse failed: \(error)")
        }
    }

    private static func parseACLDeleteResponse(_ body: Data) throws -> [GBACLDeleteResult] {
        guard !body.isEmpty else {
            throw InspectorError.invalidResponse("Empty AssocDeleteResponse")
        }
        do {
            var reader = ByteReader(body)
            let count = Int(try reader.readUInt8())
            var results: [GBACLDeleteResult] = []
            for _ in 0..<count {
                let ltkID = try reader.readBytes(4)
                let code = try reader.readUInt8()
                results.append(GBACLDeleteResult(ltkID: ltkID, success: code == 0))
            }
            guard reader.isAtEnd else {
                throw InspectorError.invalidResponse("AssocDeleteResponse has \(reader.remaining) trailing bytes")
            }
            return results
        } catch let error as InspectorError {
            throw error
        } catch {
            throw InspectorError.invalidResponse("AssocDeleteResponse parse failed: \(error)")
        }
    }

    // MARK: Misc helpers

    private static func category(for opcode: UInt8) -> InspectorLogCategory {
        switch opcode {
        case GBOpCode.productInfoRequest, GBOpCode.productInfoResponse:
            return .productInfo
        case GBOpCode.localModelRequest, GBOpCode.localModelResponse:
            return .model
        case GBOpCode.pbkdfParamReq...GBOpCode.provisionResult:
            return .association
        case GBOpCode.assocQueryRequest...GBOpCode.assocDeleteNotify:
            return .acl
        case GBOpCode.sessionReq...GBOpCode.heartbeat:
            return .session
        case GBOpCode.netConfigRequest...GBOpCode.netConfigResult:
            return .business
        default:
            return .business
        }
    }

    private static func describePayload(opcode: UInt8, body: Data) -> String {
        guard !body.isEmpty else { return "empty body" }
        switch opcode {
        case GBOpCode.productInfoResponse:
            if let first = body.first, first != 0 {
                return "\(body.count) B retCode=\(first) \(GBProtocolNames.productInfoRetCode(first))"
            }
            return "\(body.count) B success"
        case GBOpCode.pbkdfParamResp, GBOpCode.pake2, GBOpCode.pakeResult,
             GBOpCode.attestResp, GBOpCode.provisionResult, GBOpCode.sessionRsp:
            if let first = body.first, first != 0 {
                return "\(body.count) B code=0x\(String(format: "%02X", first)) \(GBProtocolNames.associationError(first))"
            }
            return "\(body.count) B success"
        case GBOpCode.propertyReadResponse, GBOpCode.propertyWriteResponse:
            if body.count >= 2 {
                return "\(body.count) B txid=\(body[0]) retCode=\(GBProtocolNames.businessRetCode(body[1]))"
            }
            return "\(body.count) B"
        case GBOpCode.actionInvokeResponse:
            if body.count >= 2 {
                return "\(body.count) B txid=\(body[0]) retCode=\(GBProtocolNames.businessRetCode(body[1]))"
            }
            return "\(body.count) B"
        case GBOpCode.netConfigRequest:
            if let request = try? GBNetConfigRequest.decode(body) {
                var parts = ["ssid=\(request.ssidString)", "passwordLength=\(request.password.count)"]
                if let country = request.country { parts.append("country=\(country)") }
                if let bssid = request.bssid { parts.append("bssid=\(bssid.hexString)") }
                if let channel = request.channel { parts.append("channel=\(channel)") }
                if let vendor = request.vendorData { parts.append("vendor=\(vendor.hexString)") }
                return "\(body.count) B " + parts.joined(separator: " ")
            }
            return "\(body.count) B malformed NetConfigReq"
        case GBOpCode.netConfigResponse:
            if let response = try? GBNetConfigResponse.decode(body) {
                return "\(body.count) B retCode=\(response.retCode) \(GBProtocolNames.netConfigRetCode(response.retCode)) statusReport=\(response.statusReport ? 1 : 0)"
            }
            return "\(body.count) B malformed NetConfigResp"
        case GBOpCode.netConfigResult:
            if let result = try? GBNetConfigResult.decode(body) {
                return "\(body.count) B statusCode=\(result.statusCode) \(GBProtocolNames.netConfigRetCode(result.statusCode))"
            }
            return "\(body.count) B malformed NetConfigResult"
        default:
            return "\(body.count) B"
        }
    }

    private static func describeBusinessEntries(_ entries: [GBBusinessEntry]) -> String {
        if entries.isEmpty { return "[]" }
        return "[" + entries.map { entry in
            switch entry.kind {
            case .value(let data):
                return "0x\(String(format: "%04X", entry.tag))=\(data.hexString)(\(data.count)B)"
            case .failure(let feedback):
                return "0x\(String(format: "%04X", entry.tag))!\(feedback) \(GBProtocolNames.feedback(feedback))"
            }
        }.joined(separator: ", ") + "]"
    }

    private static func makeTxID() -> UInt8 {
        GBCrypto.randomBytes(1).first ?? 1
    }

    private static func nonce(_ leading: UInt8) -> Data {
        var nonce = Data([leading])
        nonce.append(Data(repeating: 0, count: 11))
        return nonce
    }

    private static func randomScalar() -> UInt256 {
        for _ in 0..<16 {
            let candidate = P256.reduceScalar(UInt256(bigEndian: GBCrypto.randomBytes(32)))
            if !candidate.isZero {
                return candidate
            }
        }
        return UInt256(1)
    }

    private static func randomSessionID() -> UInt16 {
        for _ in 0..<16 {
            let bytes = GBCrypto.randomBytes(2)
            let value = UInt16(bytes[0]) | UInt16(bytes[1]) << 8
            if value != 0 {
                return value
            }
        }
        return 1
    }

    private static func fixedDID(_ did: Data?) -> Data {
        if let did, did.count == 11 {
            return did
        }
        return GBCrypto.randomBytes(11)
    }

    private static func formatDuration(_ interval: TimeInterval) -> String {
        String(format: "%.1f ms", interval * 1000)
    }

    private func performOnQueue<T>(_ body: () -> T) -> T {
        if DispatchQueue.getSpecific(key: queueKey) != nil {
            return body()
        }
        return queue.sync(execute: body)
    }

    private func performOnQueue<T>(_ body: () throws -> T) rethrows -> T {
        if DispatchQueue.getSpecific(key: queueKey) != nil {
            return try body()
        }
        return try queue.sync(execute: body)
    }

    private func log(
        _ level: InspectorLogLevel,
        _ category: InspectorLogCategory,
        _ title: String,
        _ detail: String = "",
        direction: InspectorLogDirection = .local,
        opcode: UInt8? = nil,
        peer: String? = nil,
        hex: Data? = nil
    ) {
        logger.log(
            level,
            category,
            title,
            detail,
            direction: direction,
            opcode: opcode,
            peer: peer ?? self.peer?.description,
            hex: hex
        )
    }

    // MARK: Supporting types

    private struct BLELink {
        let identifier: String
        var attMTU: UInt16
        let send: (Data) -> Void
    }

    private final class Waiter {
        let id = UUID()
        let requestOpcode: UInt8
        let expectedOpcode: UInt8
        let expectedName: String
        private var continuation: CheckedContinuation<Data, Error>?
        private var completed = false

        init(
            requestOpcode: UInt8,
            expectedOpcode: UInt8,
            expectedName: String,
            continuation: CheckedContinuation<Data, Error>
        ) {
            self.requestOpcode = requestOpcode
            self.expectedOpcode = expectedOpcode
            self.expectedName = expectedName
            self.continuation = continuation
        }

        func resume(_ result: Result<Data, Error>) {
            guard !completed else { return }
            completed = true
            let continuation = self.continuation
            self.continuation = nil
            continuation?.resume(with: result)
        }
    }

    private final class ModelCollector {
        let id = UUID()
        let jobID: UInt32
        let startedAt = Date()
        var storageType: UInt8 = 0
        var sha256: Data?
        var totalSize: Int?
        var data = Data()
        private var continuation: CheckedContinuation<GBModelQueryResult, Error>?
        private var completed = false

        var elapsed: TimeInterval { Date().timeIntervalSince(startedAt) }

        init(jobID: UInt32, continuation: CheckedContinuation<GBModelQueryResult, Error>) {
            self.jobID = jobID
            self.continuation = continuation
        }

        func resume(_ result: Result<GBModelQueryResult, Error>) {
            guard !completed else { return }
            completed = true
            let continuation = self.continuation
            self.continuation = nil
            continuation?.resume(with: result)
        }
    }
}
