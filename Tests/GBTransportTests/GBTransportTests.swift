import XCTest
@testable import GBTransport
@testable import GBCodec
@testable import GBCrypto

final class GBTransportTests: XCTestCase {
    func testTransportFrameRoundTrip() throws {
        let ack = GBTransportFrame.ack(seq: 7)
        XCTAssertEqual(try GBTransportFrame.decode(try ack.encoded()), ack)

        let data = GBTransportFrame.reliable(type: .start, seq: 3, payload: Data([1, 2, 3]))
        XCTAssertEqual(try GBTransportFrame.decode(try data.encoded()), data)

        let unreliable = GBTransportFrame.unreliable(payload: Data("hello".utf8))
        XCTAssertEqual(try GBTransportFrame.decode(try unreliable.encoded()), unreliable)

        let params = GBTransportParams(txWindow: 4, maxRxBuf: 8192, syncNonce: Data([1, 2, 3, 4]))
        let response = GBTransportFrame.syncResponse(params: params)
        XCTAssertEqual(try GBTransportFrame.decode(try response.encoded()), response)

        let confirm = GBTransportFrame.syncConfirm(params: params)
        XCTAssertEqual(try GBTransportFrame.decode(try confirm.encoded()), confirm)

        // Invalid reserved version bit.
        XCTAssertThrowsError(try GBTransportFrame.decode(Data([0x01, 0x00, 0x00])))
        // Reliable frame missing sequence is rejected by encoder.
        let bad = GBTransportFrame(flag: GBTransportFlag(isReliable: true, type: 0), payload: Data())
        XCTAssertThrowsError(try bad.encoded())
    }

    func testSyncHandshakeAndReliableMessaging() throws {
        var wireAB: [Data] = []
        var wireBA: [Data] = []
        var receivedAtB: [Data] = []
        var config = GBReliableTransport.Configuration()
        config.mss = 8
        config.delayedAckInterval = 0.01

        var a: GBReliableTransport!
        var b: GBReliableTransport!
        var queueAB: [GBTransportFrame] = []
        var queueBA: [GBTransportFrame] = []
        var now = 0.0

        a = GBReliableTransport(configuration: config, clock: { now }, sendRaw: { data in
            wireAB.append(data)
            queueAB.append(try! GBTransportFrame.decode(data))
        })
        b = GBReliableTransport(configuration: config, clock: { now }, sendRaw: { data in
            wireBA.append(data)
            queueBA.append(try! GBTransportFrame.decode(data))
        })
        b.onMessage = { receivedAtB.append($0) }

        a.initiateSync(now: now)
        XCTAssertEqual(try GBTransportFrame.decode(wireAB[0]).flag.type, GBUnreliableFrameType.syncRequest.rawValue)

        // Pump frames until both sides are synchronized.
        for _ in 0..<10 {
            while !queueAB.isEmpty {
                let frame = queueAB.removeFirst()
                b.receive(frame, now: now)
            }
            while !queueBA.isEmpty {
                let frame = queueBA.removeFirst()
                a.receive(frame, now: now)
            }
        }
        XCTAssertTrue(a.snapshot.isSynced)
        XCTAssertTrue(b.snapshot.isSynced)

        let message = Data("0123456789abcdefghij".utf8) // 20 bytes -> 3 fragments at MSS 8
        try a.sendReliable(message, now: now)
        XCTAssertFalse(queueAB.isEmpty)
        XCTAssertTrue(queueBA.isEmpty)

        for _ in 0..<20 {
            while !queueAB.isEmpty {
                b.receive(queueAB.removeFirst(), now: now)
            }
            while !queueBA.isEmpty {
                a.receive(queueBA.removeFirst(), now: now)
            }
        }
        XCTAssertEqual(receivedAtB, [message])
        XCTAssertEqual(a.snapshot.unackedCount, 0)
        XCTAssertEqual(a.snapshot.unsentCount, 0)
        XCTAssertTrue(queueAB.isEmpty)
    }

    func testRetransmissionOnTimeout() throws {
        var sentFrames: [Data] = []
        var now = 0.0
        var config = GBReliableTransport.Configuration()
        config.initialRetransmitTimeout = 0.5
        config.mss = 4
        var a: GBReliableTransport!
        var b: GBReliableTransport!
        var queueToB: [GBTransportFrame] = []
        var queueToA: [GBTransportFrame] = []

        a = GBReliableTransport(configuration: config, clock: { now }, sendRaw: { data in
            sentFrames.append(data)
            queueToB.append(try! GBTransportFrame.decode(data))
        })
        b = GBReliableTransport(configuration: config, clock: { now }, sendRaw: { data in
            queueToA.append(try! GBTransportFrame.decode(data))
        })
        // Ignore messages from a to b initially to force a retransmission.
        queueToB.removeAll()
        queueToA.removeAll()

        // Sync manually.
        a.initiateSync(now: now)
        for _ in 0..<4 {
            while !queueToB.isEmpty { b.receive(queueToB.removeFirst(), now: now) }
            while !queueToA.isEmpty { a.receive(queueToA.removeFirst(), now: now) }
        }
        XCTAssertTrue(a.snapshot.isSynced)

        try a.sendReliable(Data("hello".utf8), now: now)
        let firstCount = sentFrames.count
        // Drop all outgoing frames from a to b.
        queueToB.removeAll()
        now = 0.51
        a.tick(now: now)
        XCTAssertEqual(a.snapshot.retryCount, 1)
        XCTAssertGreaterThan(sentFrames.count, firstCount - 1)
        XCTAssertFalse(queueToB.isEmpty)
        XCTAssertEqual(a.snapshot.retransmitTimeout, 1.0, accuracy: 0.0001)
    }

    func testSessionCipherRoundTripAndTamper() throws {
        let key = Data(repeating: 0x22, count: 16)
        let client = GBSessionCipher(sessionKey: key, localSessionID: 0x1111, peerSessionID: 0x2222, localDirection: 0)
        let device = GBSessionCipher(sessionKey: key, localSessionID: 0x2222, peerSessionID: 0x1111, localDirection: 1)

        var flag = GBSessionFlag()
        flag.insert(.hasSrcDID)
        flag.insert(.hasDstDID)
        let srcDID = Data(repeating: 0x01, count: 11)
        let dstDID = Data(repeating: 0x02, count: 11)
        let payload = Data("encrypted payload".utf8)

        let wire = try client.seal(plaintext: payload, msgID: 1, flag: flag, srcDID: srcDID, dstDID: dstDID)
        let opened = try device.open(wire)
        XCTAssertEqual(opened.payload, payload)
        XCTAssertEqual(opened.msgID, 1)
        XCTAssertEqual(opened.srcDID, srcDID)
        XCTAssertEqual(opened.dstDID, dstDID)
        XCTAssertEqual(opened.flag, flag.union(.encrypted))

        var tampered = wire
        tampered[tampered.count - 1] ^= 0x01
        XCTAssertThrowsError(try device.open(tampered))

        // Wrong wire session ID is rejected before decryption.
        XCTAssertThrowsError(try client.open(wire))

        // Response from device mirrors DID flags and uses the client session ID on the wire.
        let response = try device.seal(
            plaintext: Data("ok".utf8),
            msgID: 1,
            flag: [.hasSrcDID, .hasDstDID],
            srcDID: dstDID,
            dstDID: srcDID
        )
        let envelope = try GBSessionCodec.parseEncryptedEnvelope(response)
        XCTAssertEqual(envelope.sessionID, 0x1111)
        let clientOpened = try client.open(response)
        XCTAssertEqual(clientOpened.payload, Data("ok".utf8))
    }

    func testSessionCipherNonIPFourByteMIC() throws {
        let key = Data(repeating: 0x22, count: 16)
        let client = GBSessionCipher(sessionKey: key, localSessionID: 0x1111, peerSessionID: 0x2222, localDirection: 0, micLength: GBSessionCodec.nonIPMICLength)
        let device = GBSessionCipher(sessionKey: key, localSessionID: 0x2222, peerSessionID: 0x1111, localDirection: 1, micLength: GBSessionCodec.nonIPMICLength)
        XCTAssertEqual(client.micLength, 4)
        XCTAssertEqual(device.micLength, 4)
        var flag = GBSessionFlag()
        flag.insert(.hasSrcDID)
        flag.insert(.hasDstDID)
        let srcDID = Data(repeating: 0x01, count: 11)
        let dstDID = Data(repeating: 0x02, count: 11)
        let payload = Data("ble payload".utf8)
        let wire = try client.seal(plaintext: payload, msgID: 1, flag: flag, srcDID: srcDID, dstDID: dstDID)
        let envelope = try GBSessionCodec.parseEncryptedEnvelope(wire)
        // Wire size compared with the 8-byte MIC layout: header + ciphertext + 4-byte MIC.
        let opened = try device.open(wire)
        XCTAssertEqual(opened.payload, payload)
        XCTAssertEqual(envelope.sessionID, 0x2222)

        let eightByte = GBSessionCipher(sessionKey: key, localSessionID: 0x1111, peerSessionID: 0x2222, localDirection: 0)
        let wire8 = try eightByte.seal(plaintext: payload, msgID: 1, flag: flag, srcDID: srcDID, dstDID: dstDID)
        XCTAssertEqual(wire.count + 4, wire8.count)

        // MIC length mismatch must fail authentication.
        let device8 = GBSessionCipher(sessionKey: key, localSessionID: 0x2222, peerSessionID: 0x1111, localDirection: 1)
        XCTAssertThrowsError(try device8.open(wire))
        XCTAssertThrowsError(try device.open(wire8))
    }

    func testSessionPlainCodecRejectsInvalidCombination() throws {
        let frame = GBSessionFrame(flag: [.hasSrcDID], srcDID: Data(repeating: 1, count: 11), payload: Data([0x46]))
        let roundTrip = try GBSessionCodec.decodePlain(try GBSessionCodec.encodePlain(frame))
        XCTAssertEqual(roundTrip, frame)

        let invalid = GBSessionFrame(flag: [.group], payload: Data())
        XCTAssertThrowsError(try GBSessionCodec.encodePlain(invalid))
    }
}
