import XCTest
import GBDeviceCoreKit
@testable import GBPairing

final class GBBLEAdvertisementTests: XCTestCase {
    private let did = Data((0..<11).map { UInt8(0x30 + $0) })

    private func makeAdvertisement(
        capability: UInt16 = GBDeviceCapability.hasProductInfoQueryID,
        productInfoQueryID: String? = "1000",
        extendData: String? = nil
    ) -> GBBLEAdvertisement {
        GBBLEAdvertisement(
            version: 0x01,
            deviceID: did,
            brandID: "A",
            categoryID: "W0",
            descriptionCode: "001",
            capability: capability,
            productInfoQueryID: productInfoQueryID,
            extendData: extendData
        )
    }

    func testAdvertisementRoundTripAndLayout() throws {
        let adv = makeAdvertisement()
        let encoded = try adv.encode()
        XCTAssertEqual(encoded.count, 31)
        // Flags AD: 02 01 06
        XCTAssertEqual(Array(encoded.prefix(3)), [0x02, 0x01, 0x06])
        // Service-data AD: len 1 + 22 + 4 = 27, type 0x16, UUID FFF0 LE
        XCTAssertEqual(encoded[3], 27)
        XCTAssertEqual(encoded[4], 0x16)
        XCTAssertEqual(Array(encoded[5...6]), [0xF0, 0xFF])
        // Version, DID, brand/category/description, capability LE, PID
        XCTAssertEqual(encoded[7], 0x01)
        XCTAssertEqual(Data(encoded[8..<19]), did)
        XCTAssertEqual(String(decoding: encoded[19..<20], as: UTF8.self), "A")
        XCTAssertEqual(String(decoding: encoded[20..<22], as: UTF8.self), "W0")
        XCTAssertEqual(String(decoding: encoded[22..<25], as: UTF8.self), "001")
        XCTAssertEqual(Array(encoded[25...26]), [0x00, 0x04])
        XCTAssertEqual(String(decoding: encoded[27..<31], as: UTF8.self), "1000")

        let parsed = try GBBLEAdvertisement.parse(encoded)
        XCTAssertEqual(parsed, adv)
        XCTAssertEqual(parsed.advertisementVersion, 0x01)
        XCTAssertEqual(parsed.provisioningTransportVersion, 0x00)
    }

    func testExtendDataWithoutProductInfoQueryID() throws {
        let adv = makeAdvertisement(
            capability: GBDeviceCapability.simulatorDefault & ~GBDeviceCapability.hasProductInfoQueryID,
            productInfoQueryID: nil,
            extendData: "XY"
        )
        let encoded = try adv.encode()
        XCTAssertEqual(encoded.count, 3 + 1 + 1 + 22 + 2)
        XCTAssertEqual(encoded[3], 25)
        let parsed = try GBBLEAdvertisement.parse(encoded)
        XCTAssertEqual(parsed.extendData, "XY")
        XCTAssertNil(parsed.productInfoQueryID)
        XCTAssertEqual(parsed.capability, adv.capability)
    }

    func testVersionNibblesAndMinimumLength() throws {
        let adv = GBBLEAdvertisement(
            version: 0x23,
            deviceID: did,
            brandID: "B",
            categoryID: "01",
            descriptionCode: "AB1",
            capability: 0,
            productInfoQueryID: nil,
            extendData: nil
        )
        let encoded = try adv.encode()
        XCTAssertEqual(encoded.count, 27)
        let parsed = try GBBLEAdvertisement.parse(encoded)
        XCTAssertEqual(parsed.advertisementVersion, 0x03)
        XCTAssertEqual(parsed.provisioningTransportVersion, 0x02)
        XCTAssertEqual(parsed.version, 0x23)
    }

    func testConfigurationInitSetsNotConfigurableBit() throws {
        let catalog = GBTemplateCatalog.loadBundled()
        let template = try XCTUnwrap(catalog.template(slug: "color-lighting"))
        var config = GBDeviceConfiguration(
            template: template,
            name: "BLE Light",
            did: did,
            staticPasscode: Data("12345678901".utf8)
        )
        config.brandID = "G"
        config.categoryID = "W0"
        config.descriptionCode = "001"
        config.capability = GBDeviceCapability.hasProductInfoQueryID | 0x0006
        config.productInfoQueryID = "1000"
        config.broadcastVersion = 0x05

        let unassociated = try GBBLEAdvertisement(configuration: config, associated: false)
        XCTAssertEqual(unassociated.capability & GBDeviceCapability.notConfigurable, 0)
        XCTAssertEqual(unassociated.productInfoQueryID, "1000")
        let encoded = try unassociated.encode()
        let reparsed = try GBBLEAdvertisement.parse(encoded)
        XCTAssertEqual(reparsed.brandID, "G")
        XCTAssertEqual(reparsed.categoryID, "W0")
        XCTAssertEqual(reparsed.descriptionCode, "001")
        XCTAssertEqual(reparsed.advertisementVersion, 0x05)

        config.capability |= GBDeviceCapability.notConfigurable
        let associated = try GBBLEAdvertisement(configuration: config, associated: true)
        XCTAssertNotEqual(associated.capability & GBDeviceCapability.notConfigurable, 0)
        let cleared = try GBBLEAdvertisement(configuration: config, associated: false)
        XCTAssertEqual(cleared.capability & GBDeviceCapability.notConfigurable, 0)

        // Empty IDs fall back to '0'; invalid PID falls back to "1000"; extend data truncates to 4.
        var fallback = config
        fallback.brandID = ""
        fallback.categoryID = ""
        fallback.descriptionCode = ""
        fallback.productInfoQueryID = "12"
        let built = try GBBLEAdvertisement(configuration: fallback, associated: false)
        XCTAssertEqual(built.brandID, "0")
        XCTAssertEqual(built.categoryID, "00")
        XCTAssertEqual(built.descriptionCode, "000")
        XCTAssertEqual(built.productInfoQueryID, "1000")

        var extended = config
        extended.capability &= ~GBDeviceCapability.hasProductInfoQueryID
        extended.extendData = "ABCDEFG"
        let extBuilt = try GBBLEAdvertisement(configuration: extended, associated: false)
        XCTAssertEqual(extBuilt.extendData, "ABCD")
        XCTAssertEqual(try extBuilt.encode().count, 31)
    }

    func testServiceDataHelpers() throws {
        let adv = makeAdvertisement(
            capability: GBDeviceCapability.simulatorDefault & ~GBDeviceCapability.hasProductInfoQueryID,
            productInfoQueryID: nil,
            extendData: "ABCD"
        )
        let encoded = try adv.encode()
        // Full AD payload value after AD type: UUID(2) + service data.
        let adValue = Data(encoded[5..<encoded.count])
        XCTAssertEqual(try GBBLEAdvertisement.parseServiceDataIncludingUUID(adValue), adv)
        // CoreBluetooth service data value without the 16-bit UUID.
        let payloadOnly = Data(adValue.dropFirst(2))
        XCTAssertEqual(try GBBLEAdvertisement.parseServiceDataPayload(payloadOnly), adv)
    }

    func testEncodeRejectsInvalidFields() {
        XCTAssertThrowsError(try makeAdvertisement(productInfoQueryID: nil).encode()) { error in
            XCTAssertEqual(error as? GBBLEAdvertisementError, .invalidProductInfoQueryID(""))
        }
        XCTAssertThrowsError(try makeAdvertisement(productInfoQueryID: "12").encode()) { error in
            XCTAssertEqual(error as? GBBLEAdvertisementError, .invalidProductInfoQueryID("12"))
        }
        XCTAssertThrowsError(try makeAdvertisement(productInfoQueryID: "10-0").encode())
        XCTAssertThrowsError(try GBBLEAdvertisement(
            version: 1,
            deviceID: Data(repeating: 1, count: 10),
            brandID: "A",
            categoryID: "W0",
            descriptionCode: "001",
            capability: 0
        ).encode())
        XCTAssertThrowsError(try GBBLEAdvertisement(
            version: 1, deviceID: did, brandID: "!", categoryID: "W0", descriptionCode: "001", capability: 0
        ).encode())
        XCTAssertThrowsError(try GBBLEAdvertisement(
            version: 1, deviceID: did, brandID: "A", categoryID: "W-", descriptionCode: "001", capability: 0
        ).encode())
        XCTAssertThrowsError(try GBBLEAdvertisement(
            version: 1, deviceID: did, brandID: "A", categoryID: "W0", descriptionCode: "0_1", capability: 0
        ).encode())
        XCTAssertThrowsError(try GBBLEAdvertisement(
            version: 1, deviceID: did, brandID: "A", categoryID: "W0", descriptionCode: "001", capability: 0, extendData: "ABCDE"
        ).encode())
        XCTAssertThrowsError(try GBBLEAdvertisement(
            version: 1, deviceID: did, brandID: "A", categoryID: "W0", descriptionCode: "001", capability: 0, extendData: "A!"
        ).encode())
        XCTAssertThrowsError(try GBBLEAdvertisement(
            version: 1, deviceID: did, brandID: "A", categoryID: "W0", descriptionCode: "001", capability: 0, flags: 0x05
        ).encode())
    }

    func testParseRejectsMalformedAdvertisements() throws {
        let valid = [UInt8](try makeAdvertisement().encode())

        // Missing service data.
        XCTAssertThrowsError(try GBBLEAdvertisement.parse(Data([0x02, 0x01, 0x06]))) { error in
            XCTAssertEqual(error as? GBBLEAdvertisementError, .missingServiceData)
        }
        // Missing flags.
        let onlyService = Data(valid[3..<valid.count])
        XCTAssertThrowsError(try GBBLEAdvertisement.parse(onlyService)) { error in
            XCTAssertEqual(error as? GBBLEAdvertisementError, .missingFlags)
        }
        // Wrong flags value.
        var wrongFlags = valid
        wrongFlags[2] = 0x05
        XCTAssertThrowsError(try GBBLEAdvertisement.parse(Data(wrongFlags)))
        // Truncated AD length.
        var truncated = valid
        truncated[3] = 40
        XCTAssertThrowsError(try GBBLEAdvertisement.parse(Data(truncated)))
        // Too long.
        XCTAssertThrowsError(try GBBLEAdvertisement.parse(Data(valid + [0x00])))
        // Unsupported UUID.
        var wrongUUID = valid
        wrongUUID[5] = 0xF1
        XCTAssertThrowsError(try GBBLEAdvertisement.parse(Data(wrongUUID))) { error in
            XCTAssertEqual(error as? GBBLEAdvertisementError, .unsupportedServiceUUID(0xFFF1))
        }
        // Service data shorter than 22 bytes.
        let shortService: [UInt8] = [0x02, 0x01, 0x06, 0x05, 0x16, 0xF0, 0xFF, 0x01, 0x00]
        XCTAssertThrowsError(try GBBLEAdvertisement.parse(Data(shortService)))
        // PID capability set but fewer than 4 trailing bytes.
        var shortPID = Array(valid.prefix(27))
        shortPID[3] = UInt8(shortPID.count - 4)
        XCTAssertThrowsError(try GBBLEAdvertisement.parse(Data(shortPID)))
        // Invalid brand char.
        var badBrand = valid
        badBrand[19] = 0x2F
        XCTAssertThrowsError(try GBBLEAdvertisement.parse(Data(badBrand)))
        // Too much trailing data when bit 10 is clear.
        var tooMuchExtra = valid
        tooMuchExtra[3] = 28
        tooMuchExtra.append(0x41)
        tooMuchExtra.append(0x00)
        tooMuchExtra[3] = 28
        XCTAssertThrowsError(try GBBLEAdvertisement.parse(Data(tooMuchExtra)))
    }
}
