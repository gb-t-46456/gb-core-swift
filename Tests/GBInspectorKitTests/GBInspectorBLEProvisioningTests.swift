import XCTest
import GBDeviceCoreKit
@testable import GBInspectorKit

private final class BLEBox<T> {
    private let lock = NSLock()
    private var storage: T

    init(_ value: T) { storage = value }

    var value: T {
        lock.lock()
        defer { lock.unlock() }
        return storage
    }

    func mutate(_ body: (inout T) -> Void) {
        lock.lock()
        defer { lock.unlock() }
        body(&storage)
    }
}

private final class BLEProvisioningFixture {
    weak var server: GBDeviceServer?
    weak var client: GBInspectorClient?
    let connHandle: UInt16 = 1
    var attMTU: UInt16 = 247

    let deviceDID = Data(repeating: 0x44, count: 11)
    let controllerDID = Data(repeating: 0x33, count: 11)
    let passcode = "12345678901"
}

final class GBInspectorBLEProvisioningTests: XCTestCase {
    private func makeFixture(
        netconfigStatusReport: Bool = true,
        handler: GBNetConfigHandler? = nil
    ) throws -> (fixture: BLEProvisioningFixture, server: GBDeviceServer, client: GBInspectorClient, config: GBDeviceConfiguration) {
        let catalog = GBTemplateCatalog.loadBundled()
        let template = try XCTUnwrap(catalog.template(slug: "color-lighting"))
        var config = GBDeviceConfiguration(
            template: template,
            name: "BLE Test Light",
            did: Data(repeating: 0x44, count: 11),
            staticPasscode: Data("12345678901".utf8)
        )
        config.pakeSalt = Data(repeating: 0x5A, count: 16)
        config.pakeIterations = 1000
        config.heartbeatEnabled = false
        config.credentials = try GBCredentials.loadBundled()
        config.netconfigStatusReport = netconfigStatusReport

        var transportConfig = GBReliableTransport.Configuration()
        transportConfig.delayedAckInterval = 0.01

        let fixture = BLEProvisioningFixture()
        let logger = InspectorLogger()
        let client = GBInspectorClient(
            logger: logger,
            controllerDID: fixture.controllerDID,
            transportConfiguration: transportConfig,
            connectTimeout: 5,
            sendDatagram: nil
        )
        let server = GBDeviceServer(
            configuration: config,
            template: template,
            aclStorage: GBInMemoryACLStorage(),
            transportConfiguration: transportConfig,
            sendDatagram: { data, _ in
                fixture.client?.handleBLEFrame(data)
            },
            enableMDNS: false
        )
        if let handler {
            server.setNetConfigHandler(handler)
        }
        fixture.server = server
        fixture.client = client
        try server.start()
        return (fixture, server, client, config)
    }

    private func connectAndEstablishSession(
        fixture: BLEProvisioningFixture,
        server: GBDeviceServer,
        client: GBInspectorClient,
        attMTU: UInt16 = 247
    ) async throws -> GBAssociationResult {
        fixture.attMTU = attMTU
        try await client.connectBLE(
            identifier: "ble-device",
            attMTU: attMTU,
            deviceDIDHex: fixture.deviceDID.hexString,
            send: { data in
                fixture.server?.handleBLEFrame(connHandle: fixture.connHandle, attMTU: fixture.attMTU, data: data)
            }
        )
        let association = try await client.associate(
            passcode: fixture.passcode,
            source: .staticPasscode,
            unitName: "BLE Room",
            unitID: Data(repeating: 0x55, count: 11),
            requestCertChain: false
        )
        _ = try await client.establishSession(
            ltk: association.ltk,
            ltkID: association.ltkID,
            controllerSessionID: 0x1357
        )
        return association
    }

    func testBLEProvisioningEndToEndWithStatusReport() async throws {
        let requestBox = BLEBox<GBNetConfigRequest?>(nil)
        let reportHolder = BLEBox<GBDeviceServer?>(nil)
        let fixture = try makeFixture(netconfigStatusReport: true, handler: { request, peer in
            XCTAssertTrue(peer.isBLE)
            requestBox.mutate { $0 = request }
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.05) {
                reportHolder.value?.reportNetConfigResult(.success)
            }
            return GBNetConfigRetCode.success.rawValue
        })
        let server = fixture.server
        let client = fixture.client
        reportHolder.mutate { $0 = server }
        defer {
            client.disconnect()
            server.stop()
        }

        try await connectAndEstablishSession(
            fixture: fixture.fixture,
            server: server,
            client: client,
            attMTU: 247
        )

        let linked = client.snapshot()
        XCTAssertEqual(linked.state, .sessionActive)
        XCTAssertEqual(linked.transportKind, .ble)
        XCTAssertEqual(linked.peer, "BLE(ble-device)")
        XCTAssertEqual(linked.bleIdentifier, "ble-device")
        XCTAssertEqual(linked.attMTU, 247)
        XCTAssertEqual(linked.mss, 240)
        XCTAssertEqual(linked.session?.micLength, GBSessionCodec.nonIPMICLength)
        XCTAssertEqual(linked.session?.ltkID.count, 4)

        // Encrypted exchange over BLE uses the 4-byte non-IP MIC.
        let encryptedInfo = try await client.readProductInfo(encrypted: true)
        XCTAssertEqual(encryptedInfo.productInfoQueryID, "1000")

        // Full NetConfig request/response/result flow.
        let request = GBNetConfigRequest(
            ssid: "BLE Lab",
            password: "password123",
            country: "CN",
            bssid: Data([1, 2, 3, 4, 5, 6]),
            channel: 6,
            vendorData: Data([0xAA])
        )
        let result = try await client.configureNetwork(request, resultTimeout: 3)
        XCTAssertEqual(result.response.retCode, GBNetConfigRetCode.success.rawValue)
        XCTAssertTrue(result.response.statusReport)
        XCTAssertEqual(result.result?.statusCode, GBNetConfigRetCode.success.rawValue)
        XCTAssertEqual(requestBox.value, request)
        XCTAssertEqual(server.snapshot.sessionCount, 1)

        // Device-side rejection from the NetConfig callback.
        server.setNetConfigHandler { _, _ in GBNetConfigRetCode.scanNameNotFound.rawValue }
        do {
            _ = try await client.configureNetwork(request, resultTimeout: 1)
            XCTFail("Expected netConfig failure")
        } catch let error as InspectorError {
            guard case .netConfig(let code) = error else {
                return XCTFail("Unexpected error \(error)")
            }
            XCTAssertEqual(code, GBNetConfigRetCode.scanNameNotFound.rawValue)
        }

        // Asynchronous failure result via NetConfigResult (0x51).
        server.setNetConfigHandler { _, _ in
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.05) {
                reportHolder.value?.reportNetConfigResult(.dhcpTimeout)
            }
            return GBNetConfigRetCode.success.rawValue
        }
        do {
            _ = try await client.configureNetwork(request, resultTimeout: 2)
            XCTFail("Expected netConfig failure")
        } catch let error as InspectorError {
            guard case .netConfig(let code) = error else {
                return XCTFail("Unexpected error \(error)")
            }
            XCTAssertEqual(code, GBNetConfigRetCode.dhcpTimeout.rawValue)
        }

        // Missing NetConfigResult times out.
        server.setNetConfigHandler { _, _ in GBNetConfigRetCode.success.rawValue }
        do {
            _ = try await client.configureNetwork(request, resultTimeout: 0.2)
            XCTFail("Expected timeout")
        } catch let error as InspectorError {
            guard case .timeout(let what) = error else {
                return XCTFail("Unexpected error \(error)")
            }
            XCTAssertEqual(what, "NetConfigResult")
        }

        // ATT MTU update adjusts the transport MSS and remains functional.
        fixture.fixture.attMTU = 23
        client.updateBLEAttMTU(23)
        let updated = client.snapshot()
        XCTAssertEqual(updated.attMTU, 23)
        XCTAssertEqual(updated.mss, 16)
        let smallInfo = try await client.readProductInfo(encrypted: true)
        XCTAssertEqual(smallInfo.modelID, encryptedInfo.modelID)

        // BLE disconnect tears down the active session on the device.
        server.bleDisconnected(connHandle: fixture.fixture.connHandle)
        XCTAssertEqual(server.snapshot.sessionCount, 0)
    }

    func testNetConfigStatusReportDisabledReturnsAfterResponse() async throws {
        let fixture = try makeFixture(netconfigStatusReport: false, handler: { _, _ in
            GBNetConfigRetCode.success.rawValue
        })
        let server = fixture.server
        let client = fixture.client
        defer {
            client.disconnect()
            server.stop()
        }
        try await connectAndEstablishSession(fixture: fixture.fixture, server: server, client: client)

        let result = try await client.configureNetwork(
            GBNetConfigRequest(ssid: "NoReport", password: "password123"),
            resultTimeout: 0.2
        )
        XCTAssertEqual(result.response.retCode, 0)
        XCTAssertFalse(result.response.statusReport)
        XCTAssertNil(result.result)
        XCTAssertEqual(fixture.fixture.attMTU, 247)

        // Device-side Result reporting still works even when StatusReport is disabled.
        server.setNetConfigHandler { _, _ in
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.05) {
                server.reportNetConfigResult(.success)
            }
            return 0
        }
        let manual = try await client.requestNetConfig(GBNetConfigRequest(ssid: "Manual", password: "password123"))
        XCTAssertEqual(manual.retCode, 0)
        let status = try await client.waitForNetConfigResult(timeout: 2)
        XCTAssertEqual(status.statusCode, 0)
        XCTAssertTrue(status.isSuccess)
    }

    func testNetConfigRejectedOnIPBearer() async throws {
        let catalog = GBTemplateCatalog.loadBundled()
        let template = try XCTUnwrap(catalog.template(slug: "color-lighting"))
        let deviceDID = Data(repeating: 0x44, count: 11)
        var config = GBDeviceConfiguration(
            template: template,
            name: "IP Test Light",
            did: deviceDID,
            staticPasscode: Data("12345678901".utf8)
        )
        config.pakeSalt = Data(repeating: 0x5A, count: 16)
        config.pakeIterations = 1000
        config.heartbeatEnabled = false
        config.credentials = try GBCredentials.loadBundled()
        config.netconfigStatusReport = true

        var transportConfig = GBReliableTransport.Configuration()
        transportConfig.delayedAckInterval = 0.01
        let linkBox = BLEBox<(server: GBDeviceServer?, client: GBInspectorClient?)>((nil, nil))
        let logger = InspectorLogger()
        let client = GBInspectorClient(
            logger: logger,
            controllerDID: Data(repeating: 0x33, count: 11),
            transportConfiguration: transportConfig,
            connectTimeout: 4,
            sendDatagram: { data, peer in
                linkBox.value.server?.handleDatagram(data, from: peer)
            }
        )
        let server = GBDeviceServer(
            configuration: config,
            template: template,
            aclStorage: GBInMemoryACLStorage(),
            transportConfiguration: transportConfig,
            sendDatagram: { data, _ in
                linkBox.value.client?.handleDatagram(data, from: GBPeer(host: "127.0.0.1", port: 41000))
            },
            enableMDNS: false
        )
        server.setNetConfigHandler { _, _ in 0 }
        linkBox.mutate {
            $0.server = server
            $0.client = client
        }
        try server.start()
        defer {
            client.disconnect()
            server.stop()
        }

        try await client.connect(host: "127.0.0.1", port: 41000, deviceDIDHex: deviceDID.hexString)
        let association = try await client.associate(
            passcode: "12345678901",
            source: .staticPasscode,
            unitName: "IP Room",
            requestCertChain: false
        )
        _ = try await client.establishSession(
            ltk: association.ltk,
            ltkID: association.ltkID,
            controllerSessionID: 0x2468
        )
        XCTAssertEqual(client.snapshot().transportKind, .udp)
        XCTAssertEqual(client.snapshot().session?.micLength, GBSessionCodec.ipMICLength)

        let response = try await client.requestNetConfig(
            GBNetConfigRequest(ssid: "Wifi", password: "password123")
        )
        XCTAssertEqual(response.retCode, GBNetConfigRetCode.bandUnsupported.rawValue)
        XCTAssertFalse(response.statusReport)
        XCTAssertFalse(response.isSuccess)

        do {
            _ = try await client.configureNetwork(
                GBNetConfigRequest(ssid: "Wifi", password: "password123"),
                resultTimeout: 0.5
            )
            XCTFail("Expected netConfig failure")
        } catch let error as InspectorError {
            guard case .netConfig(let code) = error else {
                return XCTFail("Unexpected error \(error)")
            }
            XCTAssertEqual(code, GBNetConfigRetCode.bandUnsupported.rawValue)
        }
    }
}
