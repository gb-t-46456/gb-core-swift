import XCTest
import GBDeviceCoreKit
@testable import GBInspectorKit

private final class LoopbackLink {
    weak var server: GBDeviceServer?
    weak var client: GBInspectorClient?
}

final class GBInspectorClientTests: XCTestCase {
    private let deviceDID = Data(repeating: 0x44, count: 11)
    private let controllerDID = Data(repeating: 0x33, count: 11)
    private let passcode = "12345678901"

    private func makeServerAndClient(
        templateSlug: String = "color-lighting",
        configure: ((inout GBDeviceConfiguration) -> Void)? = nil
    ) throws -> (server: GBDeviceServer, client: GBInspectorClient, config: GBDeviceConfiguration, logger: InspectorLogger, link: LoopbackLink) {
        let catalog = GBTemplateCatalog.loadBundled()
        let template = try XCTUnwrap(catalog.template(slug: templateSlug))
        var config = GBDeviceConfiguration(
            template: template,
            name: "Inspector Test Light",
            did: deviceDID,
            staticPasscode: Data(passcode.utf8)
        )
        config.pakeSalt = Data(repeating: 0x5A, count: 16)
        config.pakeIterations = 1000
        config.heartbeatEnabled = false
        config.credentials = try GBCredentials.loadBundled()
        configure?(&config)

        var transportConfig = GBReliableTransport.Configuration()
        transportConfig.delayedAckInterval = 0.01
        let link = LoopbackLink()
        let logger = InspectorLogger()
        let client = GBInspectorClient(
            logger: logger,
            controllerDID: controllerDID,
            transportConfiguration: transportConfig,
            connectTimeout: 4,
            sendDatagram: { data, peer in
                link.server?.handleDatagram(data, from: peer)
            }
        )
        let server = GBDeviceServer(
            configuration: config,
            template: template,
            aclStorage: GBInMemoryACLStorage(),
            transportConfiguration: transportConfig,
            sendDatagram: { data, _ in
                link.client?.handleDatagram(data, from: GBPeer(host: "127.0.0.1", port: 41000))
            },
            enableMDNS: false
        )
        link.client = client
        link.server = server
        try server.start()
        return (server, client, config, logger, link)
    }

    func testFullControllerFlowWithLoopbackServer() async throws {
        let (server, client, config, logger, _) = try makeServerAndClient()
        defer {
            client.disconnect()
            server.stop()
        }

        try await client.connect(host: "127.0.0.1", port: 41000, deviceDIDHex: deviceDID.hexString)
        let snap = client.snapshot()
        XCTAssertEqual(snap.state, .synced)
        XCTAssertEqual(snap.peer, "127.0.0.1:41000")
        XCTAssertEqual(snap.deviceDIDHex, deviceDID.hexString)
        XCTAssertEqual(snap.controllerDIDHex, controllerDID.hexString)
        XCTAssertEqual(snap.transportStats?.isSynced, true)

        // Plaintext product info before association.
        let plainInfo = try await client.readProductInfo()
        XCTAssertEqual(plainInfo.modelID, config.modelID)
        XCTAssertEqual(plainInfo.categoryCode, config.normalizedCategoryCode)
        XCTAssertEqual(plainInfo.heartbeatPeriod, config.heartbeatPeriod)
        XCTAssertEqual(plainInfo.modelStorageType, config.modelStorageType.rawValue)
        XCTAssertEqual(plainInfo.feature, config.feature)
        XCTAssertEqual(plainInfo.productInfoQueryID, config.productInfoQueryID)

        // Full association (PBKDF -> PAKE1/2/3 -> Attest -> Provision).
        let unitID = Data(repeating: 0x55, count: 11)
        let association = try await client.associate(
            passcode: passcode,
            source: .staticPasscode,
            unitName: "Living Room",
            unitID: unitID,
            requestCertChain: true
        )
        XCTAssertEqual(association.ltk.count, 16)
        XCTAssertEqual(association.ltkID, Data(GBCrypto.sha256(association.ltk).prefix(4)))
        XCTAssertEqual(association.unitID, unitID)
        XCTAssertEqual(association.unitName, "Living Room")
        XCTAssertEqual(association.salt, config.pakeSalt)
        XCTAssertEqual(association.iterations, 1000)
        XCTAssertEqual(association.attestation.signature.count, 64)
        XCTAssertEqual(association.attestation.nonce.count, 16)
        XCTAssertFalse(association.attestation.certChain.isEmpty)
        XCTAssertEqual(association.passcodeSource, .staticPasscode)
        XCTAssertEqual(server.snapshot.aclCount, 1)
        XCTAssertFalse(server.snapshot.windowOpen)
        XCTAssertTrue(server.snapshot.timeSynced)
        XCTAssertEqual(client.snapshot().state, .associated)

        // Session establishment.
        let session = try await client.establishSession(
            ltk: association.ltk,
            ltkID: association.ltkID,
            controllerSessionID: 0x1357
        )
        XCTAssertEqual(session.controllerSessionID, 0x1357)
        XCTAssertNotEqual(session.deviceSessionID, 0)
        XCTAssertEqual(session.ltkID, association.ltkID)
        XCTAssertEqual(session.txMsgID, 1)
        XCTAssertEqual(session.rxMsgID, 0)
        XCTAssertEqual(client.snapshot().state, .sessionActive)
        XCTAssertEqual(server.snapshot.sessionCount, 1)

        // Encrypted product info.
        let encryptedInfo = try await client.readProductInfo(encrypted: true)
        XCTAssertEqual(encryptedInfo, plainInfo)

        // Local model transfer + CBOR parse.
        let modelResult = try await client.queryModel(jobID: 1)
        XCTAssertEqual(modelResult.jobID, 1)
        XCTAssertEqual(modelResult.data, server.modelData)
        XCTAssertEqual(modelResult.sha256, GBCrypto.sha256(server.modelData))
        XCTAssertEqual(modelResult.storageType, config.modelStorageType.rawValue)
        XCTAssertNil(modelResult.parseError)
        let model = try XCTUnwrap(modelResult.model)
        XCTAssertGreaterThanOrEqual(model.services.count, 2)
        let colorService = try XCTUnwrap(model.service(iid: 2))
        XCTAssertNotNil(colorService.property(pid: 1))
        let powerProperty = try XCTUnwrap(model.property(tag: 0x0201))
        XCTAssertEqual(powerProperty.name, "light-on-off")
        XCTAssertTrue(powerProperty.isReadable)
        XCTAssertTrue(powerProperty.isWritable)
        XCTAssertTrue(powerProperty.isNotifiable)
        XCTAssertEqual(powerProperty.parsedFormat, .bool)

        // Property read.
        let initialRead = try await client.readProperties(tags: [0x0201])
        XCTAssertEqual(initialRead.txid >= 0, true)
        XCTAssertEqual(initialRead.retCode, 0)
        let initialEntry = try XCTUnwrap(initialRead.entries.first)
        XCTAssertEqual(initialEntry.tag, 0x0201)
        XCTAssertFalse(initialEntry.isFailure)
        let initialValue = try powerProperty.decode(try XCTUnwrap(initialEntry.value))
        XCTAssertNotNil(initialValue.int64Value)

        // Property write + automatic property report notification.
        let reportExpectation = expectation(description: "property report")
        let reportBox = LockedBox<[GBPropertyReport]>([])
        client.onPropertyReport = { report in
            reportBox.mutate { $0.append(report) }
            reportExpectation.fulfill()
        }
        let writeResult = try await client.writeProperties(
            [GBPropertyWriteItem(tag: 0x0201, value: Data([0x01]))]
        )
        XCTAssertEqual(writeResult.retCode, 0)
        XCTAssertTrue(writeResult.failures.isEmpty)
        await fulfillment(of: [reportExpectation], timeout: 3)
        let firstReport = reportBox.value.first
        XCTAssertEqual(firstReport?.entries.first?.tag, 0x0201)
        XCTAssertEqual(firstReport?.entries.first?.value, Data([0x01]))
        client.onPropertyReport = nil

        // Property write failure (brightness 0 out of [1, 100]).
        let invalidWrite = try await client.writeProperties(
            [GBPropertyWriteItem(tag: 0x0202, value: Data([0x00]))]
        )
        XCTAssertEqual(invalidWrite.retCode, 1)
        let failure = try XCTUnwrap(invalidWrite.failures.first)
        XCTAssertEqual(failure.tag, 0x0202)
        XCTAssertEqual(failure.feedback, 10)

        // Verify the new power value was persisted on the device.
        let readBack = try await client.readProperties(tags: [0x0201])
        XCTAssertEqual(readBack.entries.first?.value, Data([0x01]))

        // Timed property write: valid future timestamp and expired timestamp.
        let future = UInt32(Date().timeIntervalSince1970) + 3600
        let timedWrite = try await client.writeProperties(
            [GBPropertyWriteItem(tag: 0x0202, value: Data([50]))],
            validTime: future
        )
        XCTAssertEqual(timedWrite.retCode, 0)
        let expiredWrite = try await client.writeProperties(
            [GBPropertyWriteItem(tag: 0x0202, value: Data([20]))],
            validTime: 1_600_000_000
        )
        XCTAssertEqual(expiredWrite.retCode, 12)

        // Action invoke (toggle, CID 2 AID 1, no inputs/outputs).
        let actionResult = try await client.invokeAction(cid: 2, aid: 1)
        XCTAssertEqual(actionResult.retCode, 0)
        XCTAssertEqual(actionResult.cid, 2)
        XCTAssertEqual(actionResult.aid, 1)
        XCTAssertEqual(actionResult.feedback, 0)
        XCTAssertTrue(actionResult.outputs.isEmpty)

        // Timed action invoke with valid timestamp.
        let timedAction = try await client.invokeAction(
            cid: 2,
            aid: 1,
            inputs: [:],
            validTime: UInt32(Date().timeIntervalSince1970) + 3600
        )
        XCTAssertEqual(timedAction.retCode, 0)

        // Heartbeat.
        try await client.sendHeartbeat()

        // ACL query (both modes).
        let records = try await client.queryACL(mode: 2)
        XCTAssertEqual(records.count, 1)
        let record = try XCTUnwrap(records.first)
        XCTAssertEqual(record.ltkID, association.ltkID)
        XCTAssertEqual(record.cfgLTKID, association.ltkID)
        XCTAssertEqual(record.permission, GBStackConstants.aclPermissionAll)
        XCTAssertEqual(record.unitID, unitID)
        XCTAssertEqual(record.unitName, "Living Room")
        XCTAssertEqual(record.ctrID, GBStackConstants.specialCtrID)
        let mode1 = try await client.queryACL(mode: 1)
        XCTAssertEqual(mode1.count, 1)
        XCTAssertEqual(mode1.first?.ltkID, association.ltkID)

        // ACL delete + AssocDeleteNotify (clears controller session).
        let notifyExpectation = expectation(description: "ACL delete notification")
        let notifyBox = LockedBox<GBACLDeleteNotification?>(nil)
        client.onACLDeleteNotification = { notification in
            notifyBox.set(notification)
            notifyExpectation.fulfill()
        }
        let deleteResults = try await client.deleteACL(ltkIDs: [association.ltkID])
        XCTAssertEqual(deleteResults.count, 1)
        XCTAssertEqual(deleteResults.first?.ltkID, association.ltkID)
        XCTAssertEqual(deleteResults.first?.success, true)
        await fulfillment(of: [notifyExpectation], timeout: 3)
        let notification = notifyBox.value
        XCTAssertEqual(notification?.unitID, unitID)
        XCTAssertEqual(notification?.unitName, "Living Room")
        XCTAssertEqual(server.snapshot.aclCount, 0)
        XCTAssertEqual(server.snapshot.sessionCount, 0)
        XCTAssertNil(client.snapshot().session)
        XCTAssertEqual(client.snapshot().state, .synced)

        // Detailed debug logs must cover every layer.
        let entries = logger.entries()
        let categories = Set(entries.map(\.category))
        XCTAssertTrue(categories.contains(.transport))
        XCTAssertTrue(categories.contains(.session))
        XCTAssertTrue(categories.contains(.association))
        XCTAssertTrue(categories.contains(.crypto))
        XCTAssertTrue(categories.contains(.productInfo))
        XCTAssertTrue(categories.contains(.model))
        XCTAssertTrue(categories.contains(.business))
        XCTAssertTrue(categories.contains(.acl))
        XCTAssertTrue(entries.contains { $0.title.contains("TX datagram") && $0.hex != nil })
        XCTAssertTrue(entries.contains { $0.title.contains("RX datagram") && $0.hex != nil })
        XCTAssertTrue(entries.contains { $0.title.contains("TX encrypted session frame") && $0.hex != nil })
        XCTAssertTrue(entries.contains { $0.title.contains("RX encrypted session frame") && $0.hex != nil })
        XCTAssertTrue(entries.contains { $0.title.contains("PAKE prover round 1") && $0.hex != nil })
        XCTAssertTrue(entries.contains { $0.title.contains("ProvisionConfig build") && $0.hex != nil })
        XCTAssertTrue(entries.contains { $0.title.contains("Session keys installed") })
        let exported = entries.first?.plainText ?? ""
        XCTAssertFalse(exported.isEmpty)

        client.disconnect()
        XCTAssertEqual(client.snapshot().state, .idle)
    }

    func testEventReportDeliveryAndDoorSensorRead() async throws {
        let (server, client, _, _, _) = try makeServerAndClient(templateSlug: "door-window-sensor")
        defer {
            client.disconnect()
            server.stop()
        }
        try await client.connect(host: "127.0.0.1", port: 41000, deviceDIDHex: deviceDID.hexString)
        let association = try await client.associate(
            passcode: passcode,
            source: .staticPasscode,
            unitName: "Front Door",
            unitID: Data(repeating: 0x66, count: 11),
            requestCertChain: false
        )
        XCTAssertTrue(association.attestation.certChain.isEmpty)
        _ = try await client.establishSession(ltk: association.ltk, ltkID: association.ltkID)

        let eventExpectation = expectation(description: "event report")
        let eventBox = LockedBox<GBEventReport?>(nil)
        client.onEventReport = { report in
            eventBox.set(report)
            eventExpectation.fulfill()
        }
        server.emitEvent(cid: 2, eid: 1)
        await fulfillment(of: [eventExpectation], timeout: 3)
        let event = eventBox.value
        XCTAssertEqual(event?.tag, 0x0201)
        XCTAssertEqual(event?.arguments.first?.tag, 1)
        XCTAssertEqual(event?.arguments.first?.value, Data([0x00]))
        client.onEventReport = nil

        // Error paths keep the connection usable.
        let info = try await client.readProductInfo(encrypted: true)
        XCTAssertFalse(info.modelID.isEmpty)
        XCTAssertFalse(info.productInfoQueryID.isEmpty)
        try await client.closeSession(reason: 1)
        XCTAssertEqual(client.snapshot().state, .associated)
        await XCTAssertThrowsErrorAsync {
            _ = try await client.readProductInfo(encrypted: true)
        }
        client.disconnect()
        XCTAssertEqual(client.snapshot().state, .idle)
        await XCTAssertThrowsErrorAsync {
            _ = try await client.readProductInfo()
        }
    }

    func testNoOOBAndDynamicPasscodeAssociation() async throws {
        // Dynamic PIN source (0x01), capability bit 0 set.
        let dynamic = try makeServerAndClient { config in
            config.capability = GBDeviceCapability.productPIN
                | GBDeviceCapability.wlan
                | GBDeviceCapability.hasProductInfoQueryID
            config.dynamicPasscode = Data("24681357902".utf8)
        }
        defer {
            dynamic.client.disconnect()
            dynamic.server.stop()
        }
        try await dynamic.client.connect(host: "127.0.0.1", port: 41000, deviceDIDHex: deviceDID.hexString)
        let dynamicAssoc = try await dynamic.client.associate(
            passcode: "24681357902",
            source: .productDynamicPIN,
            unitName: "Dynamic PIN",
            unitID: Data(repeating: 0x88, count: 11),
            requestCertChain: false
        )
        XCTAssertEqual(dynamicAssoc.ltk.count, 16)
        XCTAssertEqual(dynamicAssoc.passcodeSource, .productDynamicPIN)
        XCTAssertEqual(dynamicAssoc.iterations, 1)
        XCTAssertEqual(dynamic.server.snapshot.aclCount, 1)
        let dynamicSession = try await dynamic.client.establishSession(
            ltk: dynamicAssoc.ltk,
            ltkID: dynamicAssoc.ltkID
        )
        XCTAssertEqual(dynamicSession.ltkID, dynamicAssoc.ltkID)

        // No-OOB product: capability bits 0..5 are all zero.
        let noOOBRig = try makeServerAndClient { config in
            config.capability = GBDeviceCapability.wlan | GBDeviceCapability.hasProductInfoQueryID
        }
        defer {
            noOOBRig.client.disconnect()
            noOOBRig.server.stop()
        }
        try await noOOBRig.client.connect(
            host: "127.0.0.1",
            port: 41000,
            deviceDIDHex: deviceDID.hexString
        )
        let noOOB = try await noOOBRig.client.associate(
            passcode: "",
            source: .noOOB,
            unitName: "NoOOB Device",
            unitID: Data(repeating: 0x77, count: 11),
            requestCertChain: false
        )
        XCTAssertEqual(noOOB.ltk.count, 16)
        XCTAssertEqual(noOOB.passcodeSource, .noOOB)
        XCTAssertEqual(noOOB.iterations, GBPAKE.noOOIterations)
        XCTAssertEqual(noOOB.salt, GBPAKE.noOOBSalt)
        let session = try await noOOBRig.client.establishSession(ltk: noOOB.ltk, ltkID: noOOB.ltkID)
        XCTAssertEqual(session.ltkID, noOOB.ltkID)

        // A static-passcode host must reject a No-OOB request.
        let strictRig = try makeServerAndClient()
        defer {
            strictRig.client.disconnect()
            strictRig.server.stop()
        }
        try await strictRig.client.connect(
            host: "127.0.0.1",
            port: 41000,
            deviceDIDHex: deviceDID.hexString
        )
        do {
            _ = try await strictRig.client.associate(
                passcode: "",
                source: .noOOB,
                unitName: "Rejected",
                requestCertChain: false
            )
            XCTFail("Expected association error")
        } catch let error as InspectorError {
            XCTAssertEqual(error, .association(code: 0x02))
        }
    }

    func testManualDIDConnectValidationAndUnknownOpcodeHandling() async throws {
        do {
            let client = GBInspectorClient()
            do {
                try await client.connect(host: "127.0.0.1", port: 41000, deviceDIDHex: "not-hex")
                XCTFail("Expected invalid DID error")
            } catch let error as InspectorError {
                XCTAssertEqual(error, .encoding("Device DID must be 22 hex characters (11 bytes)"))
            }
        }

        // Connect without DID, then query product info and verify the DID can
        // still be supplied before association.
        let (server, client, config, _, _) = try makeServerAndClient()
        defer {
            client.disconnect()
            server.stop()
        }
        try await client.connect(host: "127.0.0.1", port: 41000)
        let info = try await client.readProductInfo()
        XCTAssertEqual(info.modelID, config.modelID)
        do {
            _ = try await client.associate(passcode: passcode, source: .staticPasscode)
            XCTFail("Expected missing DID error")
        } catch let error as InspectorError {
            XCTAssertEqual(error, .deviceDIDMissing)
        }
    }
}

private func XCTAssertThrowsErrorAsync(
    _ expression: () async throws -> Void,
    file: StaticString = #filePath,
    line: UInt = #line
) async {
    do {
        try await expression()
        XCTFail("Expected error to be thrown", file: file, line: line)
    } catch {
        // Expected.
    }
}

/// Minimal thread-safe box used to ferry callback values back to the async test.
private final class LockedBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var storage: T

    init(_ value: T) {
        self.storage = value
    }

    var value: T {
        lock.lock()
        defer { lock.unlock() }
        return storage
    }

    func set(_ value: T) {
        lock.lock()
        storage = value
        lock.unlock()
    }

    func mutate(_ body: (inout T) -> Void) {
        lock.lock()
        body(&storage)
        lock.unlock()
    }
}
