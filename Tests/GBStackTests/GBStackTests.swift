import XCTest
@testable import GBStack
@testable import GBTransport
@testable import GBCodec
@testable import GBCrypto
@testable import GBModel

private final class VirtualClock {
    var now: TimeInterval = 1000
}

private final class TestLink {
    weak var controller: MockController?
    weak var server: GBDeviceServer?
}

private final class MockController {
    let peer = GBPeer(host: "127.0.0.1", port: 41000)
    let clock: VirtualClock
    let transport: GBReliableTransport
    let sendDatagram: (Data, GBPeer) -> Void
    var incomingPayloads: [Data] = []
    var incomingEncryptedFrames: [GBSessionFrame] = []
    var incomingFrames: [GBSessionFrame] = []
    var sessionCipher: GBSessionCipher?
    private var nextMsgID: UInt32 = 1
    let controllerDID = Data(repeating: 0x33, count: 11)

    init(clock: VirtualClock, sendDatagram: @escaping (Data, GBPeer) -> Void) {
        self.clock = clock
        self.sendDatagram = sendDatagram
        var config = GBReliableTransport.Configuration()
        config.delayedAckInterval = 0.01
        let clockRef = clock
        let peerRef = peer
        let send = sendDatagram
        self.transport = GBReliableTransport(
            configuration: config,
            clock: { clockRef.now },
            sendRaw: { data in send(data, peerRef) }
        )
        self.transport.onMessage = { [weak self] message in
            self?.handleSessionMessage(message)
        }
    }

    func receiveDatagram(_ data: Data) {
        guard let frame = try? GBTransportFrame.decode(data) else { return }
        transport.receive(frame)
    }

    private func handleSessionMessage(_ message: Data) {
        guard let first = message.first else { return }
        if first & GBSessionFlag.encrypted.rawValue != 0 {
            guard let cipher = sessionCipher else { return }
            guard let frame = try? cipher.open(message) else { return }
            incomingEncryptedFrames.append(frame)
            incomingFrames.append(frame)
            incomingPayloads.append(frame.payload)
        } else {
            guard let frame = try? GBSessionCodec.decodePlain(message) else { return }
            incomingFrames.append(frame)
            incomingPayloads.append(frame.payload)
        }
    }

    func sync() {
        transport.initiateSync()
    }

    func sendPlain(_ payload: Data) throws {
        let frame = GBSessionFrame(flag: [], payload: payload)
        let wire = try GBSessionCodec.encodePlain(frame)
        try transport.sendReliable(wire, now: clock.now)
    }

    func sendEncrypted(
        _ opcode: UInt8,
        data: Data = Data(),
        includeDIDs: Bool = true
    ) throws {
        guard let cipher = sessionCipher else {
            XCTFail("session cipher not established")
            return
        }
        var flag: GBSessionFlag = []
        var src: Data?
        var dst: Data?
        if includeDIDs {
            flag = [.hasSrcDID, .hasDstDID]
            src = controllerDID
            dst = deviceDID
        }
        let wire = try cipher.seal(
            plaintext: Data([opcode]) + data,
            msgID: nextMsgID,
            flag: flag,
            srcDID: src,
            dstDID: dst
        )
        nextMsgID += 1
        try transport.sendReliable(wire, now: clock.now)
    }

    var deviceDID = Data()

    func pop(_ opcode: UInt8) -> Data? {
        guard let index = incomingPayloads.firstIndex(where: { $0.first == opcode }) else {
            return nil
        }
        let payload = incomingPayloads.remove(at: index)
        return Data(payload.dropFirst())
    }

    func count(_ opcode: UInt8) -> Int {
        incomingPayloads.filter { $0.first == opcode }.count
    }
}

final class GBStackTests: XCTestCase {
    private func makeServerAndController(templateSlug: String = "color-lighting") throws -> (GBDeviceServer, MockController, GBDeviceConfiguration, VirtualClock, GBACLRecord?) {
        let catalog = try GBTemplateCatalog.loadBundled()
        let template = try XCTUnwrap(catalog.template(slug: templateSlug))
        let did = Data(repeating: 0x44, count: 11)
        var config = GBDeviceConfiguration(
            template: template,
            name: "Test Light",
            did: did,
            staticPasscode: Data("12345678901".utf8)
        )
        config.pakeSalt = Data(repeating: 0x5A, count: 16)
        config.pakeIterations = 1000
        config.heartbeatEnabled = false
        config.credentials = try GBCredentials.loadBundled()

        let clock = VirtualClock()
        let link = TestLink()
        var transportConfig = GBReliableTransport.Configuration()
        transportConfig.delayedAckInterval = 0.01
        let server = GBDeviceServer(
            configuration: config,
            template: template,
            aclStorage: GBInMemoryACLStorage(),
            transportConfiguration: transportConfig,
            clock: { clock.now },
            sendDatagram: { data, _ in link.controller?.receiveDatagram(data) },
            enableMDNS: false
        )
        let controller = MockController(clock: clock) { data, peer in
            link.server?.handleDatagram(data, from: peer)
        }
        controller.deviceDID = did
        link.server = server
        link.controller = controller
        try server.start()
        return (server, controller, config, clock, nil)
    }

    private func associate(
        server: GBDeviceServer,
        controller: MockController,
        config: GBDeviceConfiguration
    ) throws -> (ltk: Data, ltkID: Data, unitID: Data, unitName: String) {
        controller.sync()
        XCTAssertTrue(server.snapshot.localPort == config.port)

        let requestPayload = Data(repeating: 0x11, count: 32) + Data([0x00, 0x00, 0x00])
        XCTAssertEqual(requestPayload.count, 35)
        try controller.sendPlain(Data([GBOpCode.pbkdfParamReq]) + requestPayload)
        let pbkdfResponse = try XCTUnwrap(controller.pop(GBOpCode.pbkdfParamResp))
        XCTAssertEqual(pbkdfResponse.count, 86)
        XCTAssertEqual(pbkdfResponse[0], 0)
        XCTAssertEqual(Data(pbkdfResponse[1..<33]), requestPayload.prefix(32))
        let respRandom = Data(pbkdfResponse[33..<65])
        XCTAssertEqual(respRandom.count, 32)
        let iterations = UInt32(pbkdfResponse[65])
            | (UInt32(pbkdfResponse[66]) << 8)
            | (UInt32(pbkdfResponse[67]) << 16)
            | (UInt32(pbkdfResponse[68]) << 24)
        XCTAssertEqual(iterations, 1000)
        XCTAssertEqual(pbkdfResponse[69], 16)
        let salt = Data(pbkdfResponse[70..<86])

        let context = GBPAKE.context(pbkdfRequestPayload: requestPayload, pbkdfResponsePayload: pbkdfResponse)
        let (w0, w1) = GBPAKE.derivePasswordValues(passcode: config.staticPasscode, salt: salt, iterations: Int(iterations))
        let x = UInt256(hex: "0000000000000000000000000000000000000000000000000000000000000007")
        let proverRound1 = GBPAKE.proverRound1(w0: w0, w1: w1, x: x)
        try controller.sendPlain(Data([GBOpCode.pake1]) + proverRound1.pACompressed)
        let pake2 = try XCTUnwrap(controller.pop(GBOpCode.pake2))
        XCTAssertEqual(pake2.count, 66)
        XCTAssertEqual(pake2[0], 0)
        let pB = Data(pake2[1..<34])
        let cB = Data(pake2[34..<66])
        let proverRound2 = try GBPAKE.proverRound2(
            round1: proverRound1,
            pB: pB,
            cB: cB,
            context: context
        )
        XCTAssertEqual(proverRound2.kae.count, 32)
        try controller.sendPlain(Data([GBOpCode.pake3]) + proverRound2.cA)
        let pakeResult = try XCTUnwrap(controller.pop(GBOpCode.pakeResult))
        XCTAssertEqual(pakeResult, Data([0]))
        let kae = proverRound2.kae
        let material = GBPAKE.keyDerivationMaterial(ke: Data(kae.suffix(16)))

        // Attestation
        let attestNonce = Data(repeating: 0x77, count: 16)
        let attestPlain = attestNonce + Data([0x00])
        let attestReq = try GBCrypto.seal(
            attestPlain,
            key: material.i2rKey,
            nonce: Data([0x41]) + Data(repeating: 0, count: 11),
            aad: Data(),
            micLength: 8
        )
        try controller.sendPlain(Data([GBOpCode.attestReq]) + attestReq)
        let attestResp = try XCTUnwrap(controller.pop(GBOpCode.attestResp))
        XCTAssertEqual(attestResp[0], 0)
        let attestCipher = Data(attestResp.dropFirst())
        let attestOpened = try XCTUnwrap(try GBCrypto.open(
            attestCipher,
            key: material.r2iKey,
            nonce: Data([0x42]) + Data(repeating: 0, count: 11),
            aad: Data(),
            micLength: 8
        ))
        XCTAssertEqual(attestOpened.count, 64)

        // Provisioning
        let provisionKeyMaterial = GBCrypto.hkdf(
            ikm: Data(kae.suffix(16)),
            salt: kae,
            info: Data("provision".utf8),
            length: 32
        )
        let ltk = Data(provisionKeyMaterial.prefix(16))
        let sk = Data(provisionKeyMaterial.suffix(16))
        let expectedLTKID = Data(GBCrypto.sha256(ltk).prefix(4))
        let unitID = Data(repeating: 0x55, count: 11)
        let unitName = "Living Room"
        let utc: UInt32 = 1_700_000_000
        var utcData = Data()
        utcData.appendLE(utc)
        let provisionTLV = TLV8Item.encode([
            TLV8Item(tag: 0x00, value: config.did),
            TLV8Item(tag: 0x01, value: utcData),
            TLV8Item(tag: 0x02, value: unitID),
            TLV8Item(tag: 0x03, value: Data(unitName.utf8)),
        ])
        let provisionEncrypted = try GBCrypto.seal(
            provisionTLV,
            key: sk,
            nonce: Data([0x43]) + Data(repeating: 0, count: 11),
            aad: Data(),
            micLength: 8
        )
        try controller.sendPlain(Data([GBOpCode.provisionConfig]) + provisionEncrypted)
        let provisionResult = try XCTUnwrap(controller.pop(GBOpCode.provisionResult))
        XCTAssertEqual(provisionResult.count, 13)
        XCTAssertEqual(provisionResult[0], 0)
        let decryptedLTKID = try XCTUnwrap(try GBCrypto.open(
            Data(provisionResult.dropFirst()),
            key: sk,
            nonce: Data([0x44]) + Data(repeating: 0, count: 11),
            aad: Data(),
            micLength: 8
        ))
        XCTAssertEqual(decryptedLTKID, expectedLTKID)

        let snapshotAfterProvision = server.snapshot
        XCTAssertEqual(snapshotAfterProvision.aclCount, 1)
        XCTAssertFalse(snapshotAfterProvision.windowOpen)
        XCTAssertTrue(snapshotAfterProvision.timeSynced)
        return (ltk, expectedLTKID, unitID, unitName)
    }

    private func establishSession(
        server: GBDeviceServer,
        controller: MockController,
        ltk: Data,
        ltkID: Data,
        controllerSessionID: UInt16 = 0x1357,
        utc: UInt32 = 1_700_000_010
    ) throws -> GBSessionCipher {
        let cScalar = UInt256(hex: "000000000000000000000000000000000000000000000000000000000000000b")
        let cPub = P256.encodeCompressed(P256.publicKey(for: cScalar))
        let authKey = GBCrypto.hkdf(ikm: ltk, salt: Data(), info: Data("auth_psk".utf8), length: 32)
        let fullHMAC = GBCrypto.hmac(key: authKey, message: cPub)
        let cHMAC = Data(fullHMAC[16..<32])
        var sessionReq = Data([0x00])
        sessionReq.append(ltkID)
        sessionReq.append(cPub)
        sessionReq.append(cHMAC)
        XCTAssertEqual(sessionReq.count, 54)
        try controller.sendPlain(Data([GBOpCode.sessionReq]) + sessionReq)
        let sessionRsp = try XCTUnwrap(controller.pop(GBOpCode.sessionRsp))
        XCTAssertEqual(sessionRsp.count, 60)
        XCTAssertEqual(sessionRsp[0], 0)
        let dPub = Data(sessionRsp[1..<34])
        let dFinished = Data(sessionRsp[34..<60])
        let dPoint = try P256.decode(dPub)
        let secret = P256.sharedSecret(privateScalar: cScalar, publicPoint: dPoint)
        let keyMaterial = GBCrypto.hkdf(ikm: secret, salt: ltk, info: Data("session".utf8), length: 32)
        let tk = Data(keyMaterial.prefix(16))
        let sk = Data(keyMaterial.suffix(16))
        let finishedPlain = try XCTUnwrap(try GBCrypto.open(
            dFinished,
            key: tk,
            nonce: Data([0x44]) + Data(repeating: 0, count: 11),
            aad: Data(),
            micLength: 8
        ))
        XCTAssertEqual(finishedPlain.count, 18)
        XCTAssertEqual(Data(finishedPlain.prefix(16)), cHMAC)
        let dSessionID = UInt16(finishedPlain[16]) | (UInt16(finishedPlain[17]) << 8)

        var cFinishedPlain = cHMAC
        cFinishedPlain.appendLE(controllerSessionID)
        cFinishedPlain.appendLE(utc)
        let cFinished = try GBCrypto.seal(
            cFinishedPlain,
            key: tk,
            nonce: Data([0x43]) + Data(repeating: 0, count: 11),
            aad: Data(),
            micLength: 8
        )
        XCTAssertEqual(cFinished.count, 30)
        try controller.sendPlain(Data([GBOpCode.sessionFinish]) + cFinished)
        XCTAssertNil(controller.pop(GBOpCode.sessionRsp))
        XCTAssertEqual(server.snapshot.sessionCount, 1)

        let cipher = GBSessionCipher(
            sessionKey: sk,
            localSessionID: controllerSessionID,
            peerSessionID: dSessionID,
            localDirection: 0
        )
        controller.sessionCipher = cipher
        return cipher
    }

    func testFullAssociationSessionAndBusinessFlow() throws {
        let (server, controller, config, _, _) = try makeServerAndController()
        defer { server.stop() }

        let association = try associate(server: server, controller: controller, config: config)
        XCTAssertEqual(association.unitName, "Living Room")
        XCTAssertEqual(server.snapshot.currentUTC, 1_700_000_000)

        _ = try establishSession(
            server: server,
            controller: controller,
            ltk: association.ltk,
            ltkID: association.ltkID
        )

        // Product info request over the encrypted session.
        try controller.sendEncrypted(GBOpCode.productInfoRequest)
        let info = try XCTUnwrap(controller.pop(GBOpCode.productInfoResponse))
        XCTAssertEqual(info[0], 0)
        let modelLen = Int(info[1])
        XCTAssertEqual(Data(info[2..<(2 + modelLen)]), config.modelID)
        let afterModel = 2 + modelLen
        XCTAssertEqual(Data(info[afterModel..<(afterModel + 3)]), config.normalizedCategoryCode)
        let lastFrame = try XCTUnwrap(controller.incomingEncryptedFrames.last)
        XCTAssertEqual(lastFrame.srcDID, config.did)
        XCTAssertEqual(lastFrame.dstDID, controller.controllerDID)

        // Local model query.
        var modelReq = Data()
        modelReq.appendLE(UInt32(1))
        modelReq.appendLE(UInt32(0))
        try controller.sendEncrypted(GBOpCode.localModelRequest, data: modelReq)
        let firstSegment = try XCTUnwrap(controller.pop(GBOpCode.localModelResponse))
        XCTAssertEqual(firstSegment[0], 0)
        XCTAssertEqual(firstSegment[1], config.modelStorageType.rawValue)
        let modelSHA = Data(firstSegment[2..<34])
        XCTAssertEqual(modelSHA, GBCrypto.sha256(server.modelData))
        let total = UInt32(firstSegment[38])
            | (UInt32(firstSegment[39]) << 8)
            | (UInt32(firstSegment[40]) << 16)
            | (UInt32(firstSegment[41]) << 24)
        XCTAssertEqual(Int(total), server.modelData.count)
        let segmentOffset = UInt32(firstSegment[42])
            | (UInt32(firstSegment[43]) << 8)
            | (UInt32(firstSegment[44]) << 16)
            | (UInt32(firstSegment[45]) << 24)
        XCTAssertEqual(segmentOffset, 0)
        let segmentLength = Int(firstSegment[46]) | (Int(firstSegment[47]) << 8)
        XCTAssertEqual(Data(firstSegment[48..<(48 + segmentLength)]), Data(server.modelData.prefix(segmentLength)))
        // Consume remaining segments and verify complete model reassembly.
        var modelData = Data(firstSegment[48..<(48 + segmentLength)])
        var offset = segmentLength
        while offset < server.modelData.count {
            let segment = try XCTUnwrap(controller.pop(GBOpCode.localModelResponse))
            XCTAssertEqual(segment[0], 0)
            let segOffset = UInt32(segment[2])
                | (UInt32(segment[3]) << 8)
                | (UInt32(segment[4]) << 16)
                | (UInt32(segment[5]) << 24)
            XCTAssertEqual(Int(segOffset), offset)
            let segLen = Int(segment[6]) | (Int(segment[7]) << 8)
            modelData.append(segment[8..<(8 + segLen)])
            offset += segLen
        }
        XCTAssertEqual(modelData, server.modelData)

        // Property read: light-on-off (CID 2, PID 1).
        try controller.sendEncrypted(GBOpCode.propertyReadRequest, data: Data([0x01, 0x02, 0x01]))
        let readResponse = try XCTUnwrap(controller.pop(GBOpCode.propertyReadResponse))
        XCTAssertEqual([UInt8](readResponse), [0x01, 0x00, 0x02, 0x01, 0x01, 0x00])

        // Property write success + automatic property report.
        let writeEntry = GBTLVItem.encode([GBTLVItem(tag: 0x0201, value: Data([0x01]))])
        try controller.sendEncrypted(GBOpCode.propertyWriteRequest, data: Data([0x02]) + writeEntry)
        let writeResponse = try XCTUnwrap(controller.pop(GBOpCode.propertyWriteResponse))
        XCTAssertEqual([UInt8](writeResponse), [0x02, 0x00])
        let report = try XCTUnwrap(controller.pop(GBOpCode.propertyReport))
        XCTAssertEqual([UInt8](report), [0x02, 0x01, 0x01, 0x01])

        // Property write out of range: brightness 0 is outside [1, 100].
        let invalidEntry = GBTLVItem.encode([GBTLVItem(tag: 0x0202, value: Data([0x00]))])
        try controller.sendEncrypted(GBOpCode.propertyWriteRequest, data: Data([0x03]) + invalidEntry)
        let invalidResponse = try XCTUnwrap(controller.pop(GBOpCode.propertyWriteResponse))
        XCTAssertEqual([UInt8](invalidResponse), [0x03, 0x01, 0x02, 0x02, 0x00, 0x0A, 0x00])

        // Timed property write, valid and expired.
        let future: UInt32 = 1_700_000_100
        var timedData = Data([0x04])
        timedData.appendLE(future)
        timedData.append(GBTLVItem.encode([GBTLVItem(tag: 0x0202, value: Data([50]))]))
        try controller.sendEncrypted(GBOpCode.timedPropertyWriteRequest, data: timedData)
        let timedResponse = try XCTUnwrap(controller.pop(GBOpCode.propertyWriteResponse))
        XCTAssertEqual([UInt8](timedResponse), [0x04, 0x00])
        XCTAssertNotNil(controller.pop(GBOpCode.propertyReport))

        var expiredData = Data([0x05])
        expiredData.appendLE(UInt32(1_600_000_000))
        expiredData.append(GBTLVItem.encode([GBTLVItem(tag: 0x0202, value: Data([20]))]))
        try controller.sendEncrypted(GBOpCode.timedPropertyWriteRequest, data: expiredData)
        let expiredResponse = try XCTUnwrap(controller.pop(GBOpCode.propertyWriteResponse))
        XCTAssertEqual([UInt8](expiredResponse), [0x05, 0x0C])

        // Action invoke (toggle, CID 2 AID 1, no input/output).
        try controller.sendEncrypted(GBOpCode.actionInvokeRequest, data: Data([0x06, 0x02, 0x01, 0x00]))
        let actionResponse = try XCTUnwrap(controller.pop(GBOpCode.actionInvokeResponse))
        XCTAssertEqual([UInt8](actionResponse), [0x06, 0x00, 0x02, 0x01, 0x00, 0x00, 0x00])

        // Unsupported opcode response.
        try controller.sendEncrypted(0x7E)
        let unsupported = try XCTUnwrap(controller.pop(GBOpCode.unsupported))
        XCTAssertEqual(unsupported, Data([0x7E]))

        // ACL query (full list).
        try controller.sendEncrypted(GBOpCode.assocQueryRequest, data: Data([0x02]))
        let queryResponse = try XCTUnwrap(controller.pop(GBOpCode.assocQueryResponse))
        XCTAssertEqual(queryResponse[0], 1)
        XCTAssertEqual(Data(queryResponse[1..<5]), association.ltkID)
        XCTAssertEqual(Data(queryResponse[5..<9]), association.ltkID)
        XCTAssertEqual(queryResponse[9], GBStackConstants.aclPermissionAll)
        XCTAssertEqual(Data(queryResponse[10..<18]), GBStackConstants.specialCtrID)
        XCTAssertEqual(Data(queryResponse[18..<29]), association.unitID)
        let unitNameRaw = Data(queryResponse[29..<45])
        XCTAssertEqual(String(data: unitNameRaw.prefix(11), encoding: .utf8), "Living Room")
        XCTAssertEqual(Data(unitNameRaw.suffix(5)), Data(repeating: 0, count: 5))

        // Delete the only ACL record: response, notify, then factory reset.
        try controller.sendEncrypted(GBOpCode.assocDeleteRequest, data: Data([0x01]) + association.ltkID)
        let deleteResponse = try XCTUnwrap(controller.pop(GBOpCode.assocDeleteResponse))
        XCTAssertEqual(deleteResponse, Data([0x01]) + association.ltkID + Data([0x00]))
        let notify = try XCTUnwrap(controller.pop(GBOpCode.assocDeleteNotify))
        XCTAssertEqual(notify, association.unitID + Data("Living Room".utf8) + Data(repeating: 0, count: 5))
        let snapshot = server.snapshot
        XCTAssertEqual(snapshot.aclCount, 0)
        XCTAssertEqual(snapshot.sessionCount, 0)
        XCTAssertTrue(snapshot.windowOpen)
        XCTAssertFalse(snapshot.timeSynced)
    }

    func testEventReportDelivery() throws {
        let (server, controller, config, _, _) = try makeServerAndController(templateSlug: "door-window-sensor")
        defer { server.stop() }
        let association = try associate(server: server, controller: controller, config: config)
        _ = try establishSession(
            server: server,
            controller: controller,
            ltk: association.ltk,
            ltkID: association.ltkID
        )
        server.emitEvent(cid: 2, eid: 1)
        let eventReport = try XCTUnwrap(controller.pop(GBOpCode.eventReport))
        // Event tag 0x0201, nested TLV argument PID 1 (status bool = false).
        XCTAssertEqual([UInt8](eventReport), [0x02, 0x01, 0x03, 0x01, 0x01, 0x00])
    }

    func testPlaintextProductInfoAndWindowClosedHandling() throws {
        let (server, controller, config, _, _) = try makeServerAndController()
        defer { server.stop() }
        controller.sync()

        // Product info is allowed before association (plaintext).
        try controller.sendPlain(Data([GBOpCode.productInfoRequest]))
        let info = try XCTUnwrap(controller.pop(GBOpCode.productInfoResponse))
        XCTAssertEqual(info[0], 0)
        let modelLen = Int(info[1])
        XCTAssertEqual(Data(info[2..<(2 + modelLen)]), config.modelID)

        // Close the association window and verify PBKDFParamReq is rejected.
        server.closeAssociationWindow()
        XCTAssertFalse(server.snapshot.windowOpen)
        let requestPayload = Data(repeating: 0x11, count: 32) + Data([0x00, 0x00, 0x00])
        try controller.sendPlain(Data([GBOpCode.pbkdfParamReq]) + requestPayload)
        let response = try XCTUnwrap(controller.pop(GBOpCode.pbkdfParamResp))
        XCTAssertEqual(response, Data([GBAssociationError.windowClosed.rawValue]))

        // Business operations received plaintext are ignored.
        try controller.sendPlain(Data([GBOpCode.propertyReadRequest, 0x01, 0x02, 0x01]))
        XCTAssertNil(controller.pop(GBOpCode.propertyReadResponse))
    }

    func testPAKEBusyAndInvalidPoint() throws {
        let (server, controller, config, _, _) = try makeServerAndController()
        defer { server.stop() }
        controller.sync()
        let requestPayload = Data(repeating: 0x22, count: 32) + Data([0x00, 0x00, 0x00])
        try controller.sendPlain(Data([GBOpCode.pbkdfParamReq]) + requestPayload)
        _ = try XCTUnwrap(controller.pop(GBOpCode.pbkdfParamResp))

        // A second PBKDF while the first PAKE is awaiting Pake1 returns BUSY.
        try controller.sendPlain(Data([GBOpCode.pbkdfParamReq]) + requestPayload)
        let busy = try XCTUnwrap(controller.pop(GBOpCode.pbkdfParamResp))
        XCTAssertEqual(busy, Data([GBAssociationError.assocBusy.rawValue]))

        // Invalid Pake1 point returns Pake2 with ERR_PARAM_INVALID.
        try controller.sendPlain(Data([GBOpCode.pake1]) + Data(repeating: 0x00, count: 33))
        let pake2 = try XCTUnwrap(controller.pop(GBOpCode.pake2))
        XCTAssertEqual(pake2, Data([GBAssociationError.paramInvalid.rawValue]))
    }
}
