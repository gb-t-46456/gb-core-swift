import XCTest
@testable import GBStack
@testable import GBCodec

final class GBNetConfigTests: XCTestCase {
    func testRequestRoundTripWithAllFields() throws {
        let request = GBNetConfigRequest(
            ssid: "Lab Network",
            password: "password123",
            country: "CN",
            bssid: Data([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]),
            channel: 0x0106,
            vendorData: Data([1, 2, 3])
        )
        let encoded = try request.encode()
        // Tag/length overhead: 6 TLV headers.
        XCTAssertEqual(encoded.count, 11 + 11 + 2 + 6 + 2 + 3 + 12)
        let decoded = try GBNetConfigRequest.decode(encoded)
        XCTAssertEqual(decoded, request)
        XCTAssertEqual(decoded.ssidString, "Lab Network")

        // Channel is little-endian on the wire: tag 0x05, len 2, 06 01.
        let bytes = [UInt8](encoded)
        let channelIndex = try XCTUnwrap(bytes.firstIndex(of: 0x05))
        XCTAssertEqual(Array(bytes[(channelIndex + 1)..<(channelIndex + 4)]), [0x02, 0x06, 0x01])
    }

    func testDecodeFollowsCStrictnessAndOptionalRules() throws {
        // Malformed optional fields are ignored, unknown tags ignored, last valid vendor wins.
        var bytes: [UInt8] = []
        bytes += [0x01, 0x04] + Array("test".utf8)
        bytes += [0x02, 0x08] + Array("12345678".utf8)
        bytes += [0x03, 0x01, 0x43] // country wrong length -> ignored
        bytes += [0x04, 0x05, 1, 2, 3, 4, 5] // bssid wrong length -> ignored
        bytes += [0x05, 0x01, 0x01] // channel wrong length -> ignored
        bytes += [0x7F, 0x02, 0x09, 0x09] // unknown tag -> ignored
        bytes += [0x0F, 0x02, 0x41, 0x42]
        bytes += [0x0F, 0x01, 0x43] // last vendor wins
        let decoded = try GBNetConfigRequest.decode(Data(bytes))
        XCTAssertEqual(decoded.ssidString, "test")
        XCTAssertEqual(decoded.password, Data("12345678".utf8))
        XCTAssertNil(decoded.country)
        XCTAssertNil(decoded.bssid)
        XCTAssertNil(decoded.channel)
        XCTAssertEqual(decoded.vendorData, Data([0x43]))

        // Valid optional fields after malformed ones still parse; duplicates last valid wins.
        let validDuplicate = Data([
            0x03, 0x02, 0x61, 0x62, // lowercase -> ignored
            0x03, 0x02, 0x55, 0x53, // "US"
            0x03, 0x02, 0x43, 0x4E, // "CN" wins
            0x05, 0x02, 0x01, 0x00,
            0x05, 0x02, 0x0B, 0x01, // 267
        ] + Array([0x01, 0x01, 0x61, 0x02, 0x08]) + Array("abcdefgh".utf8))
        let dupDecoded = try GBNetConfigRequest.decode(validDuplicate)
        XCTAssertEqual(dupDecoded.country, "CN")
        XCTAssertEqual(dupDecoded.channel, 267)
    }

    func testDecodeRejectsInvalidRequiredFields() {
        func assertThrows(_ bytes: [UInt8], file: StaticString = #filePath, line: UInt = #line) {
            XCTAssertThrowsError(try GBNetConfigRequest.decode(Data(bytes)), file: file, line: line)
        }
        // Truncated header / payload.
        assertThrows([0x01])
        assertThrows([0x01, 0x05, 0x61])
        // Missing required fields.
        assertThrows([0x01, 0x01, 0x61])
        assertThrows([0x02, 0x08] + Array("abcdefgh".utf8))
        // Empty SSID.
        assertThrows([0x01, 0x00, 0x02, 0x08] + Array("abcdefgh".utf8))
        // SSID > 32.
        assertThrows([0x01, 33] + Array(repeating: 0x61, count: 33) + [0x02, 0x08] + Array("abcdefgh".utf8))
        // Password too short / too long.
        assertThrows([0x01, 0x01, 0x61, 0x02, 0x07] + Array("abcdefg".utf8))
        assertThrows([0x01, 0x01, 0x61, 0x02, 65] + Array(repeating: 0x61, count: 65))
        // Duplicate required fields.
        assertThrows([0x01, 0x01, 0x61, 0x01, 0x01, 0x62, 0x02, 0x08] + Array("abcdefgh".utf8))
        assertThrows([0x01, 0x01, 0x61, 0x02, 0x08] + Array("abcdefgh".utf8) + [0x02, 0x08] + Array("abcdefgh".utf8))
    }

    func testEncodeRejectsInvalidRequests() {
        XCTAssertThrowsError(try GBNetConfigRequest(ssid: "", password: "12345678").encode())
        XCTAssertThrowsError(try GBNetConfigRequest(ssid: String(repeating: "a", count: 33), password: "12345678").encode())
        XCTAssertThrowsError(try GBNetConfigRequest(ssid: "a", password: "1234567").encode())
        XCTAssertThrowsError(try GBNetConfigRequest(ssid: "a", password: String(repeating: "a", count: 65)).encode())
        XCTAssertThrowsError(try GBNetConfigRequest(ssid: "a", password: "12345678", country: "cn").encode())
        XCTAssertThrowsError(try GBNetConfigRequest(ssid: "a", password: "12345678", country: "CHN").encode())
        XCTAssertThrowsError(try GBNetConfigRequest(ssid: "a", password: "12345678", bssid: Data([1, 2, 3])).encode())
    }

    func testResponseAndResultCodecs() throws {
        let ok = GBNetConfigResponse(retCode: GBNetConfigRetCode.success, statusReport: true)
        XCTAssertEqual(try ok.encode(), Data([0, 1]))
        XCTAssertEqual(try GBNetConfigResponse.decode(Data([0, 1])), ok)
        XCTAssertTrue(ok.isSuccess)
        XCTAssertEqual(ok.code, .success)

        let rejected = GBNetConfigResponse(retCode: .scanNameNotFound, statusReport: false)
        XCTAssertEqual(try rejected.encode(), Data([12, 0]))
        XCTAssertEqual(try GBNetConfigResponse.decode(Data([12, 0])), rejected)
        XCTAssertFalse(rejected.isSuccess)
        XCTAssertEqual(rejected.code, .scanNameNotFound)

        // Response decoding requires exactly 2 bytes and StatusReport 0/1.
        XCTAssertThrowsError(try GBNetConfigResponse.decode(Data([0])))
        XCTAssertThrowsError(try GBNetConfigResponse.decode(Data([0, 1, 2])))
        XCTAssertThrowsError(try GBNetConfigResponse.decode(Data([0, 2])))

        let resultOk = GBNetConfigResult(statusCode: GBNetConfigRetCode.success)
        XCTAssertEqual(try resultOk.encode(), Data([0]))
        XCTAssertEqual(try GBNetConfigResult.decode(Data([0])), resultOk)
        XCTAssertTrue(resultOk.isSuccess)
        let resultFail = GBNetConfigResult(statusCode: .dhcpTimeout)
        XCTAssertEqual(try resultFail.encode(), Data([17]))
        XCTAssertEqual(try GBNetConfigResult.decode(Data([17])), resultFail)
        XCTAssertFalse(resultFail.isSuccess)
        XCTAssertThrowsError(try GBNetConfigResult.decode(Data()))
        XCTAssertThrowsError(try GBNetConfigResult.decode(Data([0, 1])))
    }

    func testBLEMSSComputation() {
        XCTAssertEqual(GBStackConstants.bleEffectiveAttMTU(0), 23)
        XCTAssertEqual(GBStackConstants.bleMSS(forAttMTU: 0), 16)
        XCTAssertEqual(GBStackConstants.bleMSS(forAttMTU: 23), 16)
        XCTAssertEqual(GBStackConstants.bleMSS(forAttMTU: 247), 240)
        XCTAssertEqual(GBStackConstants.bleEffectiveAttMTU(517), 517)
        XCTAssertEqual(GBStackConstants.bleMSS(forAttMTU: 517), 510)
    }

    func testRetCodeNames() {
        XCTAssertEqual(GBNetConfigRetCode.success.rawValue, 0)
        XCTAssertEqual(GBNetConfigRetCode.bandUnsupported.rawValue, 11)
        XCTAssertEqual(GBNetConfigRetCode.scanNameNotFound.rawValue, 12)
        XCTAssertEqual(GBNetConfigRetCode.scanUnknown.rawValue, 13)
        XCTAssertEqual(GBNetConfigRetCode.assocUnreachable.rawValue, 14)
        XCTAssertEqual(GBNetConfigRetCode.assocAuthFail.rawValue, 15)
        XCTAssertEqual(GBNetConfigRetCode.assocUnknown.rawValue, 16)
        XCTAssertEqual(GBNetConfigRetCode.dhcpTimeout.rawValue, 17)
        XCTAssertEqual(GBNetConfigRetCode.dhcpUnknown.rawValue, 18)
    }
}
