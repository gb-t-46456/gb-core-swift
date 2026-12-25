import XCTest
import GBDeviceCoreKit
@testable import GBPairing

final class GBDeviceQRCodeTests: XCTestCase {
    private let did = Data((0..<11).map { UInt8($0 + 0x10) })
    private let categoryCode = Data([0x00, 0x57, 0x30])
    private let modelID = Data([0x00, 0x47, 0x42, 0x53, 0x57, 0x30, 0x01, 0x00, 0x01, 0x00])
    private let typeURN = "urn:gb-t-46456:device:color-lighting:00005730:gb:color-lighting:1"

    private func makeCode(
        host: String = "192.168.1.20",
        port: UInt16 = 41000,
        passcode: String = "12345678901",
        source: GBPasscodeSource = .staticPasscode,
        capability: UInt16 = GBDeviceCapability.simulatorDefault,
        categoryID: String = "W0",
        name: String? = "Living Room Light",
        typeURN: String? = nil
    ) throws -> GBDeviceQRCode {
        try GBDeviceQRCode(
            did: did,
            host: host,
            port: port,
            passcode: passcode,
            passcodeSource: source,
            capability: capability,
            categoryID: categoryID,
            categoryCode: categoryCode,
            modelID: modelID,
            productInfoQueryID: "1000",
            name: name,
            typeURN: typeURN
        )
    }

    func testRoundTripCanonicalPayload() throws {
        let code = try makeCode(name: "客厅吸顶灯 A&B + %20", typeURN: typeURN)
        let payload = try code.encodedString()
        XCTAssertTrue(payload.hasPrefix("gb-t-46456://add?v=1&"))
        XCTAssertTrue(payload.contains("did=\(did.hexString)"))
        XCTAssertTrue(payload.contains("host=192.168.1.20"))
        XCTAssertTrue(payload.contains("port=41000"))
        XCTAssertTrue(payload.contains("psrc=00"))
        XCTAssertTrue(payload.contains("ps=12345678901"))
        XCTAssertTrue(payload.contains("cap=0620"))
        XCTAssertTrue(payload.contains("cat=W0"))
        XCTAssertTrue(payload.contains("catcode=005730"))
        XCTAssertTrue(payload.contains("model=00474253573001000100"))
        XCTAssertTrue(payload.contains("piq=1000"))

        let parsed = try GBDeviceQRCode.parse(payload)
        XCTAssertEqual(parsed, code)
        XCTAssertEqual(try parsed.encodedString(), payload)
    }

    func testRoundTripWithoutOptionalFields() throws {
        let code = try makeCode(name: nil, typeURN: nil)
        let payload = try code.encodedString()
        XCTAssertFalse(payload.contains("name="))
        XCTAssertFalse(payload.contains("type="))
        XCTAssertEqual(try GBDeviceQRCode.parse(payload), code)
    }

    func testNoOOBPasscodeIsOmitted() throws {
        let code = try makeCode(passcode: "", source: .noOOB, capability: 0)
        let payload = try code.encodedString()
        XCTAssertTrue(payload.contains("psrc=ff"))
        XCTAssertFalse(payload.contains("ps="))
        let parsed = try GBDeviceQRCode.parse(payload)
        XCTAssertEqual(parsed.passcodeSource, .noOOB)
        XCTAssertEqual(parsed.passcode, "")
        XCTAssertEqual(parsed, code)
    }

    func testDynamicPasscodeAndIPv6HostRoundTrip() throws {
        let code = try makeCode(
            host: "fe80::1",
            port: 65535,
            passcode: "98765432109",
            source: .configDynamicPIN,
            capability: 0x0621
        )
        let parsed = try GBDeviceQRCode.parse(try code.encodedString())
        XCTAssertEqual(parsed.host, "fe80::1")
        XCTAssertEqual(parsed.port, 65535)
        XCTAssertEqual(parsed.passcodeSource, .configDynamicPIN)
        XCTAssertEqual(parsed.passcode, "98765432109")
        XCTAssertEqual(parsed, code)
    }

    func testParseTrimsLeadingAndTrailingWhitespace() throws {
        let code = try makeCode()
        let payload = "\n  " + (try code.encodedString()) + "  \r\n"
        XCTAssertEqual(try GBDeviceQRCode.parse(payload), code)
    }

    func testConvenienceInitUsesConfigurationAndPreferredSource() throws {
        let staticPasscode = Data("12345678901".utf8)
        let dynamicPasscode = Data("98765432109".utf8)
        var config = GBDeviceConfiguration(
            name: "Dynamic Device",
            did: did,
            categoryID: "W0",
            categoryCode: categoryCode,
            modelID: modelID,
            capability: GBDeviceCapability.staticPasscode | GBDeviceCapability.configPIN,
            staticPasscode: staticPasscode,
            dynamicPasscode: dynamicPasscode,
            pakeSalt: Data(repeating: 0x11, count: 16)
        )
        XCTAssertEqual(GBDeviceQRCode.preferredPasscodeSource(for: config), .configDynamicPIN)
        let dynamicCode = try GBDeviceQRCode(configuration: config, host: "10.0.0.8", port: 4040, typeURN: typeURN)
        XCTAssertEqual(dynamicCode.passcodeSource, .configDynamicPIN)
        XCTAssertEqual(dynamicCode.passcode, "98765432109")
        XCTAssertEqual(dynamicCode.typeURN, typeURN)
        XCTAssertEqual(dynamicCode.did, did)
        XCTAssertEqual(dynamicCode.categoryCode, categoryCode)
        XCTAssertEqual(dynamicCode.modelID, modelID)
        XCTAssertEqual(dynamicCode.productInfoQueryID, "1000")
        XCTAssertEqual(dynamicCode.name, "Dynamic Device")

        config.capability = GBDeviceCapability.staticPasscode
        XCTAssertEqual(GBDeviceQRCode.preferredPasscodeSource(for: config), .staticPasscode)
        let staticCode = try GBDeviceQRCode(configuration: config, host: "10.0.0.8", port: 4040)
        XCTAssertEqual(staticCode.passcode, "12345678901")

        config.capability = 0
        XCTAssertEqual(GBDeviceQRCode.preferredPasscodeSource(for: config), .noOOB)
        let noOobCode = try GBDeviceQRCode(configuration: config, host: "10.0.0.8", port: 4040)
        XCTAssertEqual(noOobCode.passcodeSource, .noOOB)
        XCTAssertEqual(noOobCode.passcode, "")
    }

    func testUnsupportedEnvelopeRejected() throws {
        XCTAssertThrowsError(try GBDeviceQRCode.parse("https://example.com/add?v=1")) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .unsupportedScheme("https"))
        }
        XCTAssertThrowsError(try GBDeviceQRCode.parse("gb-t-46456://remove?v=1")) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .unsupportedAction("remove"))
        }
        XCTAssertThrowsError(try GBDeviceQRCode.parse("gb-t-46456://add/?v=1")) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .missingField("did"))
        }
        XCTAssertThrowsError(try GBDeviceQRCode.parse("gb-t-46456://add/extra?v=1")) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .malformedPayload)
        }
        XCTAssertThrowsError(try GBDeviceQRCode.parse("gb-t-46456://add?v=1#frag")) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .malformedPayload)
        }
        var payload = try makeCode().encodedString()
        payload = payload.replacingOccurrences(of: "v=1", with: "v=2")
        XCTAssertThrowsError(try GBDeviceQRCode.parse(payload)) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .unsupportedVersion("2"))
        }
        XCTAssertThrowsError(try GBDeviceQRCode.parse("not a uri")) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .malformedPayload)
        }
    }

    func testMalformedAndDuplicateFieldsRejected() throws {
        let base = try makeCode().encodedString()

        let missingDID = base.replacingOccurrences(of: "&did=\(did.hexString)", with: "")
        XCTAssertThrowsError(try GBDeviceQRCode.parse(missingDID)) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .missingField("did"))
        }

        let duplicate = base + "&port=41001"
        XCTAssertThrowsError(try GBDeviceQRCode.parse(duplicate)) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .duplicateField("port"))
        }
    }

    func testFieldValidationRejectsBadValues() throws {
        XCTAssertThrowsError(try makeCode(host: ""))
        XCTAssertThrowsError(try makeCode(host: " 192.168.1.2"))
        XCTAssertThrowsError(try makeCode(host: "bad host"))
        XCTAssertThrowsError(try makeCode(host: "host/path"))
        XCTAssertThrowsError(try makeCode(port: 0))
        XCTAssertThrowsError(try makeCode(passcode: "1234"))
        XCTAssertThrowsError(try makeCode(passcode: "1234567890a"))
        XCTAssertThrowsError(try makeCode(passcode: "12345678901", source: .noOOB))
        XCTAssertThrowsError(try makeCode(passcode: "", source: .staticPasscode))
        XCTAssertThrowsError(try makeCode(categoryID: "W"))
        XCTAssertThrowsError(try makeCode(categoryID: "W-"))
        XCTAssertThrowsError(try makeCode(categoryID: "中文"))
        XCTAssertThrowsError(try makeCode(name: ""))
        XCTAssertThrowsError(try makeCode(name: "Bad\nName"))
        XCTAssertThrowsError(try makeCode(name: " leading"))
        XCTAssertThrowsError(try makeCode(typeURN: "not-a-urn"))

        let valid = try makeCode()
        XCTAssertThrowsError(try GBDeviceQRCode(
            did: Data(repeating: 0x01, count: 10),
            host: "10.0.0.1", port: 1, passcode: "12345678901",
            passcodeSource: .staticPasscode, capability: 0x0620,
            categoryID: "W0", categoryCode: Data([0, 0, 0]),
            modelID: Data([0x01]), productInfoQueryID: "1000"
        ))
        XCTAssertThrowsError(try GBDeviceQRCode(
            did: valid.did, host: "10.0.0.1", port: 1, passcode: "12345678901",
            passcodeSource: .staticPasscode, capability: 0x0620,
            categoryID: "W0", categoryCode: Data([0, 0]),
            modelID: Data([0x01]), productInfoQueryID: "1000"
        ))
        XCTAssertThrowsError(try GBDeviceQRCode(
            did: valid.did, host: "10.0.0.1", port: 1, passcode: "12345678901",
            passcodeSource: .staticPasscode, capability: 0x0620,
            categoryID: "W0", categoryCode: Data([0, 0, 0]),
            modelID: Data(), productInfoQueryID: "1000"
        ))
        XCTAssertThrowsError(try GBDeviceQRCode(
            did: valid.did, host: "10.0.0.1", port: 1, passcode: "12345678901",
            passcodeSource: .staticPasscode, capability: 0x0620,
            categoryID: "W0", categoryCode: Data([0, 0, 0]),
            modelID: Data([0x01]), productInfoQueryID: "查询"
        ))
    }

    func testParseRejectsMalformedHexAndPasscodeOmission() throws {
        let base = try makeCode().encodedString()
        func replace(_ needle: String, _ replacement: String) -> String {
            base.replacingOccurrences(of: needle, with: replacement)
        }
        let cases: [(String, String)] = [
            (replace("did=\(did.hexString)", "did=0011"), "did"),
            (replace("did=\(did.hexString)", "did=zz112233445566778899aabb"), "did"),
            (replace("port=41000", "port=041000"), "port"),
            (replace("port=41000", "port=70000"), "port"),
            (replace("port=41000", "port=0"), "port"),
            (replace("psrc=00", "psrc=ab"), "psrc"),
            (replace("ps=12345678901", "ps=123"), "ps"),
            (replace("cap=0620", "cap=620"), "cap"),
            (replace("cat=W0", "cat=W-"), "cat"),
            (replace("catcode=005730", "catcode=05730"), "catcode"),
            (replace("model=00474253573001000100", "model=abc"), "model"),
            (replace("piq=1000", "piq="), "piq"),
        ]
        for (payload, field) in cases {
            XCTAssertThrowsError(try GBDeviceQRCode.parse(payload), "expected failure for \(field)") { error in
                guard case GBDeviceQRCodeError.invalidField(let actual, _) = error else {
                    return XCTFail("unexpected error \(error) for \(field)")
                }
                XCTAssertEqual(actual, field)
            }
        }

        let noOob = try makeCode(passcode: "", source: .noOOB, capability: 0).encodedString()
        XCTAssertThrowsError(try GBDeviceQRCode.parse(noOob + "&ps=12345678901")) { error in
            guard case GBDeviceQRCodeError.invalidField(let field, _) = error else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertEqual(field, "ps")
        }
    }
}
