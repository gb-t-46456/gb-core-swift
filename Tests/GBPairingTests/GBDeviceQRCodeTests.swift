import XCTest
import GBDeviceCoreKit
@testable import GBPairing

final class GBDeviceQRCodeTests: XCTestCase {
    private let did = Data((0..<11).map { UInt8($0 + 0x10) })
    private let categoryCode = Data([0x00, 0x57, 0x30])
    private let modelID = Data([0x00, 0x47, 0x42, 0x53, 0x57, 0x30, 0x01, 0x00, 0x01, 0x00])
    private let typeURN = "urn:gb-t-46456:device:color-lighting:00005730:gb:color-lighting:1"
    private let validPasscode = "48291736501"
    private let validPasscode2 = "90785634123"

    private func makeCode(
        host: String = "192.168.1.20",
        port: UInt16 = 41000,
        passcode: String = "48291736501",
        source: GBPasscodeSource = .staticPasscode,
        capability: UInt16? = nil,
        categoryID: String? = nil,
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
            categoryCode: capability != nil ? categoryCode : nil,
            modelID: capability != nil ? modelID : nil,
            productInfoQueryID: capability != nil ? "1000" : nil,
            typeURN: typeURN
        )
    }

    private func makeE1Code(
        host: String = "192.168.1.20",
        port: UInt16 = 41000,
        passcode: String = "48291736501",
        manufacturerData: Data? = nil,
        vendorExtension: String? = nil
    ) throws -> GBDeviceQRCode {
        try GBDeviceQRCode(
            did: did,
            host: host,
            port: port,
            passcode: passcode,
            passcodeSource: .scanProductQR,
            capability: 0x0624,
            productInfoQueryID: "1000",
            formatVersion: GBAppendixE1.currentVersion,
            vendorID: Data(did.prefix(3)),
            brandID: "1",
            descriptionCode: Data("000".utf8),
            productInfoQueryIDData: Data("1000".utf8),
            manufacturerData: manufacturerData,
            vendorExtension: vendorExtension
        )
    }

    private var legacyV2Payload: String {
        [
            "gb-t-46456://add?v=2",
            "did=\(did.hexString)",
            "host=192.168.1.20",
            "port=41000",
            "psrc=00",
            "ps=\(validPasscode)",
            "name=Living%20Room%20Light",
        ].joined(separator: "&")
    }

    private var legacyPayload: String {
        [
            "gb-t-46456://add?v=1",
            "did=\(did.hexString)",
            "host=192.168.1.20",
            "port=41000",
            "psrc=00",
            "ps=\(validPasscode)",
            "cap=0620",
            "cat=W0",
            "catcode=005730",
            "model=00474253573001000100",
            "piq=1000",
            "name=Living%20Room%20Light",
            "type=\(typeURN.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? "")",
        ].joined(separator: "&")
    }

    // MARK: - Appendix E.1.7 manual passcode

    func testManualPasscodeCheckDigitAndValidation() {
        let cases: [(String, UInt8)] = [
            ("4829173650", 1),
            ("9078563412", 3),
            ("3141592653", 9),
            ("2718281828", 9),
            ("5318008123", 3),
            ("6092837465", 5),
        ]
        for (first10, expected) in cases {
            XCTAssertEqual(GBManualPasscode.checkDigit(forFirst10: first10), expected, first10)
            XCTAssertTrue(GBManualPasscode.isValid(first10 + String(expected)), first10)
        }
        XCTAssertFalse(GBManualPasscode.isValid("48291736500"))
        XCTAssertFalse(GBManualPasscode.isValid("1234"))
        XCTAssertFalse(GBManualPasscode.isValid("4829173650a"))
        XCTAssertTrue(GBManualPasscode.isAllowedFirst10("4829173650"))
        XCTAssertFalse(GBManualPasscode.isAllowedFirst10("0123456789"))
        XCTAssertFalse(GBManualPasscode.isAllowedFirst10("9876543210"))
        XCTAssertFalse(GBManualPasscode.isAllowedFirst10("1111111111"))
        XCTAssertTrue(Data("48291736501".utf8).isValidManualPasscode)
        XCTAssertEqual(GBManualPasscode.formatted("48291736501"), "4829-173-6501")
        // Generated passcodes conform to E.1.7.
        for _ in 0..<20 {
            let generated = GBDeviceConfiguration.makeRandomPasscode()
            XCTAssertTrue(generated.isValidManualPasscode, generated.hexString)
        }
    }

    // MARK: - Appendix E.1 binary payload

    func testCRC16IHDirectVectors() {
        XCTAssertEqual(GBAppendixE1.crc16IH(Data("123456789".utf8)), 0x6918)
        XCTAssertEqual(GBAppendixE1.crc16IH(Data((1...9).map { UInt8($0) })), 0xBE4B)
    }

    func testE1PayloadBinaryLayoutAndRoundTrip() throws {
        let payload = try GBAppendixE1Payload(
            capability: 0x0624,
            vendorID: Data([0x10, 0x11, 0x12]),
            brandID: "1",
            productInfoQueryID: Data("1000".utf8),
            descriptionCode: Data("000".utf8),
            passcode: validPasscode,
            manufacturerData: Data([0xAA, 0xBB, 0xCC])
        )
        let data = try payload.binaryData()
        XCTAssertEqual(Array(data.prefix(3)), [0x20, 0xC4, 0x80], "version/capability/RFU MSB-first packing")
        XCTAssertEqual(Array(data[0..<7]), [0x20, 0xC4, 0x80, 0x10, 0x11, 0x12, 0x31])
        XCTAssertEqual(data[7], 4)
        XCTAssertEqual(Data(data[8..<12]), Data("1000".utf8))
        XCTAssertEqual(Data(data[12..<15]), Data("000".utf8))
        XCTAssertEqual(Data(data[15..<26]), Data(validPasscode.utf8))
        XCTAssertEqual(data[26], 3)
        XCTAssertEqual(Data(data[27..<30]), Data([0xAA, 0xBB, 0xCC]))
        let crc = GBAppendixE1.crc16IH(data.subdata(in: 0..<(data.count - 2)))
        XCTAssertEqual(data[30], UInt8(crc & 0xFF))
        XCTAssertEqual(data[31], UInt8(crc >> 8))

        XCTAssertEqual(try GBAppendixE1Payload.decode(binaryData: data), payload)
        let withoutManu = try GBAppendixE1Payload(
            capability: 0x0624,
            vendorID: Data([0x10, 0x11, 0x12]),
            brandID: "1",
            productInfoQueryID: Data("1000".utf8),
            descriptionCode: Data("000".utf8),
            passcode: validPasscode
        )
        XCTAssertEqual(try GBAppendixE1Payload.decode(binaryData: try withoutManu.binaryData()), withoutManu)
        XCTAssertEqual(try withoutManu.binaryData().count, 28)

        var tampered = data
        tampered[tampered.count - 1] ^= 0x01
        XCTAssertThrowsError(try GBAppendixE1Payload.decode(binaryData: tampered)) { error in
            guard case GBDeviceQRCodeError.invalidField(let field, _) = error else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertEqual(field, "crc16")
        }
    }

    func testE1PayloadRejectsInvalidFields() throws {
        let vendorID = Data([0x10, 0x11, 0x12])
        let description = Data("000".utf8)
        let requiredBits = GBAppendixE1Payload.requiredCapabilityBits
        XCTAssertThrowsError(try GBAppendixE1Payload(
            capability: requiredBits & ~GBDeviceCapability.configScansProductQR,
            vendorID: vendorID, brandID: "0",
            descriptionCode: description, passcode: validPasscode
        ))
        XCTAssertThrowsError(try GBAppendixE1Payload(
            capability: requiredBits, vendorID: Data([1, 2]), brandID: "0",
            descriptionCode: description, passcode: validPasscode
        ))
        XCTAssertThrowsError(try GBAppendixE1Payload(
            capability: requiredBits, vendorID: vendorID, brandID: "AB",
            descriptionCode: description, passcode: validPasscode
        ))
        XCTAssertThrowsError(try GBAppendixE1Payload(
            capability: requiredBits, vendorID: vendorID, brandID: "0",
            productInfoQueryID: Data(repeating: 0x41, count: 33),
            descriptionCode: description, passcode: validPasscode
        ))
        XCTAssertThrowsError(try GBAppendixE1Payload(
            capability: requiredBits, vendorID: vendorID, brandID: "0",
            descriptionCode: Data([1, 2]), passcode: validPasscode
        ))
        XCTAssertThrowsError(try GBAppendixE1Payload(
            capability: requiredBits, vendorID: vendorID, brandID: "0",
            descriptionCode: description, passcode: "00000000000"
        ))
        XCTAssertThrowsError(try GBAppendixE1Payload(
            capability: requiredBits, vendorID: vendorID, brandID: "0",
            descriptionCode: description, passcode: validPasscode,
            manufacturerData: Data()
        ))
        XCTAssertThrowsError(try GBAppendixE1Payload(
            version: 2, capability: requiredBits, vendorID: vendorID, brandID: "0",
            descriptionCode: description, passcode: validPasscode
        ))
    }

    // MARK: - Appendix E.1 envelope and vendor extension

    func testE1QRCodeRoundTripAndHTTPSEnvelope() throws {
        let code = try makeE1Code(manufacturerData: Data([0x01, 0x02]))
        let payload = try code.encodedString()
        XCTAssertTrue(payload.hasPrefix("gb="))
        XCTAssertTrue(payload.contains("&m=v1."))
        XCTAssertFalse(payload.contains("gb://"))
        XCTAssertFalse(payload.contains("did="))
        XCTAssertLessThanOrEqual(payload.count, 128)

        let parsed = try GBDeviceQRCode.parse(payload)
        XCTAssertEqual(parsed, code)
        XCTAssertEqual(parsed.did, did)
        XCTAssertEqual(parsed.host, "192.168.1.20")
        XCTAssertEqual(parsed.port, 41000)
        XCTAssertEqual(parsed.passcode, validPasscode)
        XCTAssertEqual(parsed.passcodeSource, .scanProductQR)
        XCTAssertEqual(parsed.capability, 0x0624)
        XCTAssertEqual(parsed.formatVersion, 1)
        XCTAssertEqual(parsed.vendorID, Data(did.prefix(3)))
        XCTAssertEqual(parsed.brandID, "1")
        XCTAssertEqual(parsed.descriptionCode, Data("000".utf8))
        XCTAssertEqual(parsed.productInfoQueryID, "1000")
        XCTAssertEqual(parsed.productInfoQueryIDData, Data("1000".utf8))
        XCTAssertEqual(parsed.manufacturerData, Data([0x01, 0x02]))
        XCTAssertEqual(try parsed.encodedString(), payload)

        let baseURL = try XCTUnwrap(URL(string: "https://example.vendor.com/p/guide"))
        let https = try code.encodedString(httpsBaseURL: baseURL)
        XCTAssertEqual(https, "https://example.vendor.com/p/guide#" + payload)
        XCTAssertEqual(try GBDeviceQRCode.parse(https), code)

        XCTAssertThrowsError(try GBDeviceQRCode.parse(payload.replacingOccurrences(of: "gb=", with: "GB="))) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .malformedPayload)
        }
    }

    func testE1StandaloneWithoutVendorExtension() throws {
        let payload = try GBAppendixE1Payload(
            capability: 0x0624,
            vendorID: Data(did.prefix(3)),
            brandID: "0",
            productInfoQueryID: Data("1000".utf8),
            descriptionCode: Data("000".utf8),
            passcode: validPasscode
        )
        let e1 = try GBAppendixE1QRCode(payload: payload)
        let text = try e1.encodedString()
        XCTAssertEqual(text, "gb=" + (try payload.encodedBase64URL()))
        let parsed = try GBAppendixE1QRCode.parse(text)
        XCTAssertEqual(parsed, e1)
        XCTAssertNil(parsed.connectionHint)
        XCTAssertNil(parsed.did)
        XCTAssertThrowsError(try GBDeviceQRCode.parse(text)) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .missingField("m"))
        }

        let unknown = try GBAppendixE1QRCode(payload: payload, vendorExtension: "vendorExt")
        let unknownText = try unknown.encodedString()
        XCTAssertTrue(unknownText.hasSuffix("&m=vendorExt"))
        let parsedUnknown = try GBAppendixE1QRCode.parse(unknownText)
        XCTAssertNil(parsedUnknown.connectionHint)
        XCTAssertEqual(parsedUnknown.vendorExtension, "vendorExt")
        XCTAssertThrowsError(try GBDeviceQRCode.parse(unknownText)) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .missingField("m"))
        }
    }

    func testConnectionHintIPv4HostnameAndPortRoundTrip() throws {
        let vendorDID = Data(did.suffix(8))
        let ipv4 = try GBAppendixE1ConnectionHint(vendorDID: vendorDID, host: "192.168.1.20", port: 41000)
        XCTAssertEqual(ipv4.addressType, .ipv4)
        XCTAssertEqual(try GBAppendixE1ConnectionHint.decode(try ipv4.encodedString()), ipv4)

        let ipv6 = try GBAppendixE1ConnectionHint(vendorDID: vendorDID, host: "fe80::1", port: 65535)
        XCTAssertEqual(ipv6.addressType, .hostname)
        XCTAssertEqual(try GBAppendixE1ConnectionHint.decode(try ipv6.encodedString()), ipv6)

        let hostname = try GBAppendixE1ConnectionHint(vendorDID: vendorDID, host: "device.local", port: 1)
        XCTAssertEqual(try GBAppendixE1ConnectionHint.decode(try hostname.encodedString()), hostname)
        XCTAssertEqual(try GBDeviceQRCode.parse(try makeE1Code(host: "fe80::1", port: 65535).encodedString()).host, "fe80::1")
        XCTAssertThrowsError(try GBAppendixE1ConnectionHint(vendorDID: Data([1, 2]), host: "10.0.0.1", port: 1))
        XCTAssertThrowsError(try GBAppendixE1ConnectionHint(vendorDID: vendorDID, host: "10.0.0.1", port: 0))
        XCTAssertThrowsError(try GBAppendixE1ConnectionHint.decode("v1.AAAA"))
        XCTAssertThrowsError(try GBAppendixE1ConnectionHint.decode("v2.AAAA"))
    }

    func testE1MalformedEnvelopesRejected() throws {
        let payload = try makeE1Code().encodedString()
        XCTAssertThrowsError(try GBAppendixE1.base64URLDecode("ab+/")) { error in
            guard case GBDeviceQRCodeError.invalidField(let field, _) = error else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertEqual(field, "gb")
        }
        XCTAssertThrowsError(try GBAppendixE1.base64URLDecode("AB", field: "gb")) { error in
            guard case GBDeviceQRCodeError.invalidField(let field, _) = error else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertEqual(field, "gb")
        }
        XCTAssertThrowsError(try GBAppendixE1.base64URLDecode("", field: "gb"))
        XCTAssertThrowsError(try GBAppendixE1.base64URLDecode("A", field: "gb"))

        func expectInvalidField(_ text: String, _ expected: String, file: StaticString = #filePath, line: UInt = #line) {
            XCTAssertThrowsError(try GBDeviceQRCode.parse(text), file: file, line: line) { error in
                guard case GBDeviceQRCodeError.invalidField(let field, _) = error else {
                    return XCTFail("unexpected error \(error)", file: file, line: line)
                }
                XCTAssertEqual(field, expected, file: file, line: line)
            }
        }
        let gbPart = try XCTUnwrap(payload.split(separator: "&").first.map(String.init))
        let mPart = try XCTUnwrap(payload.split(separator: "&").dropFirst().first.map(String.init))
        XCTAssertThrowsError(try GBDeviceQRCode.parse(payload + "&m=vendorExt")) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .duplicateField("m"))
        }
        expectInvalidField(gbPart + "&m=bad%20", "m")
        expectInvalidField(payload + "&x=1", "x")
        expectInvalidField(mPart + "&" + gbPart, "payload") // m before gb
        XCTAssertThrowsError(try GBDeviceQRCode.parse(mPart)) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .missingField("gb"))
        }
        XCTAssertThrowsError(try GBDeviceQRCode.parse("gb=not*base64")) { error in
            guard case GBDeviceQRCodeError.invalidField(let field, _) = error else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertEqual(field, "gb")
        }
        let tooLong = "gb=" + String(repeating: "A", count: 126)
        XCTAssertThrowsError(try GBDeviceQRCode.parse(tooLong)) { error in
            guard case GBDeviceQRCodeError.invalidField(let field, _) = error else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertEqual(field, "payload")
        }
        XCTAssertThrowsError(try GBDeviceQRCode.parse("http://example.com/p#\(payload)")) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .unsupportedScheme("http"))
        }
        let baseURL = try XCTUnwrap(URL(string: "https://example.com/p#frag"))
        XCTAssertThrowsError(try makeE1Code().encodedString(httpsBaseURL: baseURL)) { error in
            guard case GBDeviceQRCodeError.invalidField(let field, _) = error else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertEqual(field, "https")
        }
        XCTAssertThrowsError(try makeE1Code().encodedString(httpsBaseURL: URL(string: "http://example.com/p")!))
    }

    // MARK: - Legacy compatibility

    func testLegacyV1PayloadParsesAndEncodesAsAppendixE1() throws {
        let parsed = try GBDeviceQRCode.parse(legacyPayload)
        XCTAssertEqual(parsed.did, did)
        XCTAssertEqual(parsed.host, "192.168.1.20")
        XCTAssertEqual(parsed.port, 41000)
        XCTAssertEqual(parsed.passcodeSource, .staticPasscode)
        XCTAssertEqual(parsed.passcode, validPasscode)
        XCTAssertEqual(parsed.capability, 0x0620)
        XCTAssertEqual(parsed.categoryID, "W0")
        XCTAssertEqual(parsed.categoryCode, categoryCode)
        XCTAssertEqual(parsed.modelID, modelID)
        XCTAssertEqual(parsed.productInfoQueryID, "1000")
        XCTAssertEqual(parsed.typeURN, typeURN)

        let reencoded = try parsed.encodedString()
        XCTAssertTrue(reencoded.hasPrefix("gb="))
        XCTAssertTrue(reencoded.contains("&m=v1."))
        XCTAssertFalse(reencoded.contains("cap="))
        XCTAssertFalse(reencoded.contains("type="))
        XCTAssertFalse(reencoded.contains("name="))
        XCTAssertFalse(reencoded.contains("gb://"))

        let reparsed = try GBDeviceQRCode.parse(reencoded)
        XCTAssertEqual(reparsed.did, did)
        XCTAssertEqual(reparsed.host, "192.168.1.20")
        XCTAssertEqual(reparsed.port, 41000)
        XCTAssertEqual(reparsed.passcode, validPasscode)
        XCTAssertEqual(reparsed.passcodeSource, .scanProductQR)
        XCTAssertEqual(reparsed.capability, 0x0624, "legacy capability is OR'd with E.1 required bits 2 and 5")
        XCTAssertEqual(reparsed.productInfoQueryID, "1000")
        XCTAssertNil(reparsed.categoryID)
        XCTAssertNil(reparsed.typeURN)
    }

    func testLegacyV2PayloadParsesAndEncodesAsAppendixE1() throws {
        let parsed = try GBDeviceQRCode.parse(legacyV2Payload)
        XCTAssertEqual(parsed.did, did)
        XCTAssertEqual(parsed.host, "192.168.1.20")
        XCTAssertEqual(parsed.port, 41000)
        XCTAssertEqual(parsed.passcodeSource, .staticPasscode)
        XCTAssertEqual(parsed.passcode, validPasscode)
        XCTAssertNil(parsed.capability)
        XCTAssertNil(parsed.categoryID)
        XCTAssertNil(parsed.categoryCode)
        XCTAssertNil(parsed.modelID)
        XCTAssertNil(parsed.productInfoQueryID)
        XCTAssertNil(parsed.typeURN)

        let reencoded = try parsed.encodedString()
        XCTAssertTrue(reencoded.hasPrefix("gb="))
        XCTAssertFalse(reencoded.contains("add"))
        XCTAssertFalse(reencoded.contains("v="))
        XCTAssertFalse(reencoded.contains("name="))
        XCTAssertFalse(reencoded.contains("gb://"))
        let reparsed = try GBDeviceQRCode.parse(reencoded)
        XCTAssertEqual(reparsed.did, did)
        XCTAssertEqual(reparsed.host, "192.168.1.20")
        XCTAssertEqual(reparsed.port, 41000)
        XCTAssertEqual(reparsed.passcode, validPasscode)
        XCTAssertEqual(reparsed.passcodeSource, .scanProductQR)
        XCTAssertEqual(reparsed.capability, GBDeviceCapability.simulatorDefault)
    }

    func testLegacyMinimalPayloadStillParses() throws {
        let payload = "gb://?did=\(did.hexString)&host=192.168.1.20&port=41000&psrc=00&ps=\(validPasscode)"
        let parsed = try GBDeviceQRCode.parse(payload)
        XCTAssertEqual(parsed.did, did)
        XCTAssertEqual(parsed.passcodeSource, .staticPasscode)
        XCTAssertEqual(parsed.passcode, validPasscode)
        let reencoded = try parsed.encodedString()
        XCTAssertTrue(reencoded.hasPrefix("gb="))
        XCTAssertEqual(try GBDeviceQRCode.parse(reencoded).did, did)
    }

    func testLegacyPayloadWithPreE17PasscodeStillParsesButCannotEncodeE1() throws {
        let oldPayload = legacyV2Payload.replacingOccurrences(of: validPasscode, with: "12345678901")
        let parsed = try GBDeviceQRCode.parse(oldPayload)
        XCTAssertEqual(parsed.passcode, "12345678901")
        XCTAssertThrowsError(try parsed.encodedString()) { error in
            guard case GBDeviceQRCodeError.invalidField(let field, _) = error else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertEqual(field, "ps")
        }
        // The legacy QR string itself remains parseable; E.1 payloads reject it.
        let e1Payload = try GBAppendixE1Payload(
            capability: 0x0624,
            vendorID: Data(did.prefix(3)),
            brandID: "0",
            productInfoQueryID: Data("1000".utf8),
            descriptionCode: Data("000".utf8),
            passcode: validPasscode
        )
        let text = try GBAppendixE1QRCode(payload: e1Payload).encodedString()
        XCTAssertNotNil(text)
    }

    func testNoOOBDevicesMustNotCarryE1QRCode() throws {
        let code = try makeCode(passcode: "", source: .noOOB)
        XCTAssertThrowsError(try code.encodedString()) { error in
            guard case GBDeviceQRCodeError.invalidField(let field, _) = error else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertEqual(field, "psrc")
        }
        let legacyNoOOB = "gb://?did=\(did.hexString)&host=192.168.1.20&port=41000&psrc=ff"
        let parsed = try GBDeviceQRCode.parse(legacyNoOOB)
        XCTAssertEqual(parsed.passcodeSource, .noOOB)
        XCTAssertEqual(parsed.passcode, "")
        XCTAssertThrowsError(try parsed.encodedString())

        let config = GBDeviceConfiguration(
            did: did,
            capability: 0,
            staticPasscode: Data(validPasscode.utf8)
        )
        XCTAssertEqual(GBDeviceQRCode.preferredPasscodeSource(for: config), .noOOB)
        XCTAssertThrowsError(try GBDeviceQRCode(configuration: config, host: "10.0.0.8", port: 4040)) { error in
            guard case GBDeviceQRCodeError.invalidField(let field, _) = error else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertEqual(field, "capability")
        }
    }

    func testLegacyEnvelopeRejectionsPreserved() throws {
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
        var legacyV2 = legacyV2Payload
        legacyV2 = legacyV2.replacingOccurrences(of: "v=2", with: "v=3")
        XCTAssertThrowsError(try GBDeviceQRCode.parse(legacyV2)) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .unsupportedVersion("3"))
        }
        let legacyBase = legacyV2Payload
        XCTAssertNoThrow(try GBDeviceQRCode.parse(legacyBase + "&x=1"))
        let base = try makeCode().encodedString()
        XCTAssertThrowsError(try GBDeviceQRCode.parse(base + "#frag")) { error in
            guard case GBDeviceQRCodeError.invalidField(let field, _) = error else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertEqual(field, "m")
        }
        let missingLegacyMetadata = legacyPayload.replacingOccurrences(of: "&cap=0620", with: "")
        XCTAssertThrowsError(try GBDeviceQRCode.parse(missingLegacyMetadata)) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .missingField("cap"))
        }
        XCTAssertThrowsError(try GBDeviceQRCode.parse("not a uri")) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .malformedPayload)
        }
    }

    func testConfigurationInitRequiresE1CapabilityAndPasscode() throws {
        let dynamicPasscode = Data(validPasscode2.utf8)
        let config = GBDeviceConfiguration(
            name: "QR Device",
            did: did,
            categoryID: "W0",
            categoryCode: categoryCode,
            brandID: "1",
            descriptionCode: "000",
            modelID: modelID,
            productInfoQueryID: "1000",
            capability: GBDeviceCapability.simulatorDefault,
            staticPasscode: Data(validPasscode.utf8),
            dynamicPasscode: dynamicPasscode,
            pakeSalt: Data(repeating: 0x11, count: 16)
        )
        XCTAssertEqual(config.capability, 0x0624)
        XCTAssertEqual(GBDeviceQRCode.preferredPasscodeSource(for: config), .scanProductQR)
        let code = try GBDeviceQRCode(configuration: config, host: "10.0.0.8", port: 4040)
        XCTAssertEqual(code.passcodeSource, .scanProductQR)
        XCTAssertEqual(code.passcode, validPasscode)
        XCTAssertEqual(code.capability, 0x0624)
        XCTAssertEqual(code.vendorID, Data(did.prefix(3)))
        XCTAssertEqual(code.brandID, "1")
        XCTAssertEqual(code.descriptionCode, Data("000".utf8))
        XCTAssertEqual(code.productInfoQueryID, "1000")
        let payload = try code.encodedString()
        XCTAssertTrue(payload.hasPrefix("gb="))
        XCTAssertEqual(try GBDeviceQRCode.parse(payload), code)

        XCTAssertThrowsError(try GBDeviceQRCode(
            configuration: config, host: "10.0.0.8", port: 4040, passcodeSource: .staticPasscode
        )) { error in
            guard case GBDeviceQRCodeError.invalidField(let field, _) = error else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertEqual(field, "psrc")
        }

        var missingBit2 = config
        missingBit2.capability = GBDeviceCapability.staticPasscode | GBDeviceCapability.wlan
        XCTAssertNotEqual(GBDeviceQRCode.preferredPasscodeSource(for: missingBit2), .scanProductQR)
        XCTAssertThrowsError(try GBDeviceQRCode(configuration: missingBit2, host: "10.0.0.8", port: 4040)) { error in
            guard case GBDeviceQRCodeError.invalidField(let field, _) = error else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertEqual(field, "capability")
        }

        var badPasscode = config
        badPasscode.staticPasscode = Data("12345678901".utf8)
        XCTAssertThrowsError(try GBDeviceQRCode(configuration: badPasscode, host: "10.0.0.8", port: 4040)) { error in
            guard case GBDeviceQRCodeError.invalidField(let field, _) = error else {
                return XCTFail("unexpected error \(error)")
            }
            XCTAssertEqual(field, "ps")
        }

        var badDescription = config
        badDescription.descriptionCode = "00"
        XCTAssertThrowsError(try GBDeviceQRCode(configuration: badDescription, host: "10.0.0.8", port: 4040))
    }

    // MARK: - General validation

    func testFieldValidationRejectsBadValues() throws {
        XCTAssertThrowsError(try makeCode(host: ""))
        XCTAssertThrowsError(try makeCode(host: " 192.168.1.2"))
        XCTAssertThrowsError(try makeCode(host: "bad host"))
        XCTAssertThrowsError(try makeCode(host: "host/path"))
        XCTAssertThrowsError(try makeCode(port: 0))
        XCTAssertThrowsError(try makeCode(passcode: "1234"))
        XCTAssertThrowsError(try makeCode(passcode: "1234567890a"))
        XCTAssertThrowsError(try makeCode(passcode: validPasscode, source: .noOOB))
        XCTAssertThrowsError(try makeCode(passcode: "", source: .staticPasscode))
        XCTAssertThrowsError(try makeCode(categoryID: "W"))
        XCTAssertThrowsError(try makeCode(categoryID: "W-"))
        XCTAssertThrowsError(try makeCode(categoryID: "中文"))
        XCTAssertThrowsError(try makeCode(typeURN: "not-a-urn"))
        XCTAssertThrowsError(try makeCode(passcode: "12345678901").encodedString())

        let valid = try makeCode()
        XCTAssertThrowsError(try GBDeviceQRCode(
            did: Data(repeating: 0x01, count: 10),
            host: "10.0.0.1", port: 1, passcode: validPasscode,
            passcodeSource: .staticPasscode, capability: 0x0624,
            categoryID: "W0", categoryCode: Data([0, 0, 0]),
            modelID: Data([0x01]), productInfoQueryID: "1000"
        ))
        XCTAssertThrowsError(try GBDeviceQRCode(
            did: valid.did, host: "10.0.0.1", port: 1, passcode: validPasscode,
            passcodeSource: .staticPasscode, capability: 0x0624,
            categoryID: "W0", categoryCode: Data([0, 0]),
            modelID: Data([0x01]), productInfoQueryID: "1000"
        ))
        XCTAssertThrowsError(try GBDeviceQRCode(
            did: valid.did, host: "10.0.0.1", port: 1, passcode: validPasscode,
            passcodeSource: .staticPasscode, capability: 0x0624,
            categoryID: "W0", categoryCode: Data([0, 0, 0]),
            modelID: Data(), productInfoQueryID: "1000"
        ))
        XCTAssertThrowsError(try GBDeviceQRCode(
            did: valid.did, host: "10.0.0.1", port: 1, passcode: validPasscode,
            passcodeSource: .staticPasscode, capability: 0x0624,
            categoryID: "W0", categoryCode: Data([0, 0, 0]),
            modelID: Data([0x01]), productInfoQueryID: "查询"
        ))
        // E.1 field validation on direct construction.
        XCTAssertThrowsError(try GBDeviceQRCode(
            did: did, host: "10.0.0.1", port: 1, passcode: validPasscode,
            passcodeSource: .scanProductQR, capability: 0x0621,
            formatVersion: 1, vendorID: Data(did.prefix(3)), brandID: "0",
            descriptionCode: Data("000".utf8), productInfoQueryIDData: Data("1000".utf8)
        ))
        XCTAssertThrowsError(try GBDeviceQRCode(
            did: did, host: "10.0.0.1", port: 1, passcode: validPasscode,
            passcodeSource: .scanProductQR, capability: 0x0624,
            formatVersion: 1, vendorID: Data([0x01, 0x02, 0x03]), brandID: "0",
            descriptionCode: Data("000".utf8), productInfoQueryIDData: Data("1000".utf8)
        ))
        XCTAssertThrowsError(try GBDeviceQRCode(
            did: did, host: "10.0.0.1", port: 1, passcode: validPasscode,
            passcodeSource: .scanProductQR, capability: 0x0624,
            formatVersion: 1, vendorID: Data(did.prefix(3)), brandID: "0",
            descriptionCode: Data("000".utf8),
            productInfoQueryIDData: Data(repeating: 0x41, count: 33)
        ))
        XCTAssertThrowsError(try GBDeviceQRCode(
            did: did, host: "10.0.0.1", port: 1, passcode: validPasscode,
            passcodeSource: .scanProductQR, capability: 0x0624,
            formatVersion: 1, vendorID: Data(did.prefix(3)), brandID: "0",
            descriptionCode: Data("000".utf8), productInfoQueryIDData: Data(),
            manufacturerData: Data()
        ))
    }

    func testParseRejectsMalformedLegacyFields() throws {
        let legacy = legacyPayload
        func replace(_ source: String, _ needle: String, _ replacement: String) -> String {
            source.replacingOccurrences(of: needle, with: replacement)
        }
        let legacyCases: [(String, String)] = [
            (replace(legacy, "port=41000", "port=041000"), "port"),
            (replace(legacy, "port=41000", "port=70000"), "port"),
            (replace(legacy, "port=41000", "port=0"), "port"),
            (replace(legacy, "did=\(did.hexString)", "did=0011"), "did"),
            (replace(legacy, "psrc=00", "psrc=ab"), "psrc"),
            (replace(legacy, "ps=\(validPasscode)", "ps=123"), "ps"),
            (replace(legacy, "cap=0620", "cap=620"), "cap"),
            (replace(legacy, "cat=W0", "cat=W-"), "cat"),
            (replace(legacy, "catcode=005730", "catcode=05730"), "catcode"),
            (replace(legacy, "model=00474253573001000100", "model=abc"), "model"),
            (replace(legacy, "piq=1000", "piq="), "piq"),
            (replace(legacy, "type=\(typeURN.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? "")", "type=not-a-urn"), "type"),
        ]
        for (payload, field) in legacyCases {
            XCTAssertThrowsError(try GBDeviceQRCode.parse(payload), "expected failure for \(field)") { error in
                guard case GBDeviceQRCodeError.invalidField(let actual, _) = error else {
                    return XCTFail("unexpected error \(error) for \(field)")
                }
                XCTAssertEqual(actual, field)
            }
        }

        let duplicate = legacyV2Payload + "&port=41001"
        XCTAssertThrowsError(try GBDeviceQRCode.parse(duplicate)) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .duplicateField("port"))
        }
        let missingDID = legacyV2Payload.replacingOccurrences(of: "did=\(did.hexString)&", with: "")
        XCTAssertThrowsError(try GBDeviceQRCode.parse(missingDID)) { error in
            XCTAssertEqual(error as? GBDeviceQRCodeError, .missingField("did"))
        }
    }
}
