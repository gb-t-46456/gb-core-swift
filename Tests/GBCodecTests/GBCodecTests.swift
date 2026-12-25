import XCTest
@testable import GBCodec

final class GBCodecTests: XCTestCase {
    func testByteCodingLittleAndBigEndian() throws {
        XCTAssertEqual(Data([0x0A, 0xFF]).hexString, "0aff")
        XCTAssertEqual(Data(hex: "0aff"), Data([0x0A, 0xFF]))
        XCTAssertNil(Data(hex: "0"))

        var data = Data()
        data.appendLE(UInt16(0x1234))
        data.appendLE(UInt32(0x89ABCDEF))
        data.appendLE(Int16(-2))
        data.appendLE(Int32(-3))
        data.appendBE(UInt16(0x1234))

        var reader = ByteReader(data)
        XCTAssertEqual(try reader.readUInt16LE(), 0x1234)
        XCTAssertEqual(try reader.readUInt32LE(), 0x89ABCDEF)
        XCTAssertEqual(try Int16(bitPattern: reader.readUInt16LE()), -2)
        XCTAssertEqual(try Int32(bitPattern: reader.readUInt32LE()), -3)
        XCTAssertEqual(try reader.readUInt16BE(), 0x1234)
        XCTAssertTrue(reader.isAtEnd)
        XCTAssertThrowsError(try reader.readUInt8())
    }

    func testVarLengthRoundTrip() throws {
        for value in [0, 1, 127, 128, 129, 2047, 2048, 4095, 65535] {
            let encoded = try GBVarLength.encode(value)
            var offset = 0
            let decoded = try GBVarLength.decode(encoded, offset: &offset)
            XCTAssertEqual(decoded, value)
            XCTAssertEqual(offset, encoded.count)
        }
        XCTAssertEqual(try GBVarLength.encode(127), Data([0x7F]))
        XCTAssertEqual(try GBVarLength.encode(128), Data([0xC2, 0x80]))
        XCTAssertEqual(try GBVarLength.encode(2047), Data([0xDF, 0xBF]))
        XCTAssertEqual(try GBVarLength.encode(2048), Data([0xE0, 0xA0, 0x80]))
        XCTAssertThrowsError(try GBVarLength.encode(65536))
        XCTAssertThrowsError(try GBVarLength.encode(-1))
        var invalidReader = ByteReader(Data([0x80]))
        XCTAssertThrowsError(try GBVarLength.decode(&invalidReader))
    }

    func testTLVAndNestedTLVRoundTrip() throws {
        let items = [
            GBTLVItem(tag: 0x0102, value: Data([1, 2, 3])),
            GBTLVItem(tag: 0x5A01, value: Data(repeating: 0xAB, count: 300)),
        ]
        let encoded = GBTLVItem.encode(items)
        XCTAssertEqual(try GBTLVItem.decode(encoded), items)

        let nested: [(tag: UInt8, value: Data)] = [
            (tag: 1, value: Data([9])),
            (tag: 2, value: Data(repeating: 0x11, count: 150)),
        ]
        let nestedData = GBTLVItem.encodeNested(nested)
        let decoded = try GBTLVItem.decodeNested(nestedData)
        XCTAssertEqual(decoded.count, 2)
        XCTAssertEqual(decoded[0].tag, 1)
        XCTAssertEqual(decoded[0].value, Data([9]))
        XCTAssertEqual(decoded[1].tag, 2)
        XCTAssertEqual(decoded[1].value, Data(repeating: 0x11, count: 150))

        XCTAssertThrowsError(try GBTLVItem.decode(Data([0x01])))
    }

    func testTLV8RoundTrip() throws {
        let items = [
            TLV8Item(tag: 0x00, value: Data(repeating: 0x01, count: 11)),
            TLV8Item(tag: 0xFF, value: Data("hello".utf8)),
        ]
        XCTAssertEqual(try TLV8Item.decode(TLV8Item.encode(items)), items)
    }

    func testValueCodecFormats() throws {
        let stringValue = try GBValueCodec.encode(.string("你好"), format: .string)
        XCTAssertEqual(try GBValueCodec.decode(stringValue, format: .string), .string("你好"))

        let array = try GBValueCodec.encode(.data(Data([1, 2, 3])), format: .uint8Array)
        XCTAssertEqual(try GBValueCodec.decode(array, format: .uint8Array), .data(Data([1, 2, 3])))

        XCTAssertEqual(try GBValueCodec.encode(.bool(true), format: .bool), Data([1]))
        XCTAssertEqual(try GBValueCodec.encode(.unsigned(0x1234), format: .uint16), Data([0x34, 0x12]))
        XCTAssertEqual(try GBValueCodec.encode(.unsigned(0x12345678), format: .uint32), Data([0x78, 0x56, 0x34, 0x12]))
        XCTAssertEqual(try GBValueCodec.encode(.signed(-2), format: .int8), Data([0xFE]))
        XCTAssertEqual(try GBValueCodec.encode(.signed(-2), format: .int16), Data([0xFE, 0xFF]))
        XCTAssertEqual(try GBValueCodec.encode(.signed(-2), format: .int32), Data([0xFE, 0xFF, 0xFF, 0xFF]))
        XCTAssertEqual(try GBValueCodec.encode(.unsigned(3), format: .bitmask8), Data([3]))
        XCTAssertEqual(try GBValueCodec.encode(.unsigned(0x0102), format: .bitmask16), Data([0x02, 0x01]))

        // scaled16 wire has a scale byte + int16 little-endian raw value.
        let scaled16 = try GBValueCodec.encode(.signed(-15), format: .scaled16, scaleByte: 2)
        XCTAssertEqual(scaled16, Data([2, 0xF1, 0xFF]))
        XCTAssertEqual(try GBValueCodec.decode(scaled16, format: .scaled16), .signed(-15))
        XCTAssertThrowsError(try GBValueCodec.decode(Data([2, 0x01]), format: .scaled16))

        let scaled32 = try GBValueCodec.encode(.signed(123456), format: .scaled32, scaleByte: 3)
        XCTAssertEqual(scaled32.count, 5)
        XCTAssertEqual(scaled32[0], 3)
        XCTAssertEqual(try GBValueCodec.decode(scaled32, format: .scaled32), .signed(123456))
        XCTAssertThrowsError(try GBValueCodec.decode(Data([3, 1, 2, 3]), format: .scaled32))

        XCTAssertThrowsError(try GBValueCodec.encode(.unsigned(256), format: .uint8))
        XCTAssertThrowsError(try GBValueCodec.decode(Data([1]), format: .uint16))
    }

    func testCBORRoundTrip() throws {
        let value: GBValue = .object([
            "name": .string("demo"),
            "count": .unsigned(3),
            "flags": .array([.bool(true), .signed(-5)]),
        ])
        let encoded = try CBOR.encode(value)
        var decoder = CBORDecoder(encoded)
        XCTAssertEqual(try decoder.decode(), value)
    }
}
