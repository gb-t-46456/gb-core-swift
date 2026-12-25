import Foundation
import GBCodec
import GBModel

extension GBDeviceServer {
    // MARK: - Property read (0x58 / 0x59)

    func handlePropertyRead(data: Data, context: IncomingContext) {
        guard let session = context.session else { return }
        guard let txid = data.first else {
            log(.warning, "业务", "属性读请求缺少 TxID", "", peer: context.peer)
            return
        }
        let body = Data(data.dropFirst())
        guard body.count % 2 == 0 else {
            log(.warning, "业务", "属性读请求标签长度非法", "长度 \(body.count)", peer: context.peer)
            sendResponse(
                opcode: GBOpCode.propertyReadResponse,
                data: Data([txid, GBBusinessRetCode.failure.rawValue]),
                context: context
            )
            return
        }

        var requestTags: [UInt16] = []
        let bytes = [UInt8](body)
        var index = 0
        while index + 1 < bytes.count {
            requestTags.append(UInt16(bytes[index]) << 8 | UInt16(bytes[index + 1]))
            index += 2
        }

        var entries = Data()
        var successCount = 0
        var failureCount = 0

        func appendFailure(tag: UInt16, feedback: GBFeedbackCode) {
            entries.append(encodeFailureTLV(tag: tag, feedback: feedback.rawValue))
            failureCount += 1
        }

        func appendSuccess(_ property: GBProperty) {
            guard let wire = try? property.wireValueData else {
                appendFailure(tag: property.tag, feedback: .formatError)
                return
            }
            entries.append(encodeBusinessTLV(tag: property.tag, value: wire))
            successCount += 1
        }

        for tag in requestTags {
            let cid = Int(tag >> 8)
            let pid = Int(tag & 0xFF)

            if !session.canRead {
                let failureTag: UInt16
                if tag == 0x0000 {
                    failureTag = 0x0000
                } else if pid == 0 {
                    failureTag = UInt16(cid << 8)
                } else {
                    failureTag = tag
                }
                appendFailure(tag: failureTag, feedback: .unauthorized)
                continue
            }

            if cid == 0 && pid == 0 {
                let properties = runtime.allProperties
                if properties.isEmpty {
                    appendFailure(tag: 0x0000, feedback: .propertyNotFound)
                } else {
                    for property in properties {
                        if property.isReadable {
                            appendSuccess(property)
                        } else {
                            appendFailure(tag: property.tag, feedback: .propertyNotReadable)
                        }
                    }
                }
            } else if pid == 0 {
                guard let service = runtime.services[cid] else {
                    appendFailure(tag: UInt16(cid << 8), feedback: .propertyNotFound)
                    continue
                }
                let properties = service.properties.values.sorted { $0.iid < $1.iid }
                if properties.isEmpty {
                    appendFailure(tag: UInt16(cid << 8), feedback: .propertyNotFound)
                } else {
                    for property in properties {
                        if property.isReadable {
                            appendSuccess(property)
                        } else {
                            appendFailure(tag: property.tag, feedback: .propertyNotReadable)
                        }
                    }
                }
            } else {
                guard let property = runtime.property(tag: tag) else {
                    appendFailure(tag: tag, feedback: .propertyNotFound)
                    continue
                }
                guard property.isReadable else {
                    appendFailure(tag: tag, feedback: .propertyNotReadable)
                    continue
                }
                appendSuccess(property)
            }
        }

        let retCode: GBBusinessRetCode
        if failureCount == 0 {
            retCode = .success
        } else if successCount == 0 {
            retCode = .failure
        } else {
            retCode = .partialSuccess
        }

        var response = Data([txid, retCode.rawValue])
        response.append(entries)
        log(
            .info,
            "业务",
            "回复属性读请求",
            "TxID \(txid)，RetCode \(retCode.rawValue)，成功 \(successCount)，失败 \(failureCount)",
            peer: context.peer
        )
        sendResponse(opcode: GBOpCode.propertyReadResponse, data: response, context: context)
    }

    // MARK: - Property write (0x5A / 0x5B)

    func handlePropertyWrite(data: Data, context: IncomingContext) {
        guard let txid = data.first else {
            log(.warning, "业务", "属性写请求缺少 TxID", "", peer: context.peer)
            return
        }
        let entriesData = Data(data.dropFirst())
        processPropertyWrite(txid: txid, entriesData: entriesData, context: context)
    }

    func handleTimedPropertyWrite(data: Data, context: IncomingContext) {
        guard let txid = data.first else {
            log(.warning, "业务", "定时属性写请求缺少 TxID", "", peer: context.peer)
            return
        }
        let rest = Data(data.dropFirst())
        guard rest.count >= 4 else {
            log(.warning, "业务", "定时属性写请求缺少 Validtime", "长度 \(data.count)", peer: context.peer)
            sendResponse(
                opcode: GBOpCode.propertyWriteResponse,
                data: Data([txid, GBBusinessRetCode.failure.rawValue]),
                context: context
            )
            return
        }
        let bytes = [UInt8](rest)
        let validTime = UInt32(bytes[0])
            | (UInt32(bytes[1]) << 8)
            | (UInt32(bytes[2]) << 16)
            | (UInt32(bytes[3]) << 24)
        if let failureCode = timedValidationFailure(validTime: validTime) {
            let retCode = GBBusinessRetCode(rawValue: failureCode) ?? .failure
            log(
                .warning,
                "业务",
                "定时属性写校验失败",
                "TxID \(txid)，RetCode \(retCode.rawValue)",
                peer: context.peer
            )
            sendResponse(
                opcode: GBOpCode.propertyWriteResponse,
                data: Data([txid, retCode.rawValue]),
                context: context
            )
            return
        }
        let entriesData = Data(rest.dropFirst(4))
        processPropertyWrite(txid: txid, entriesData: entriesData, context: context)
    }

    private func processPropertyWrite(txid: UInt8, entriesData: Data, context: IncomingContext) {
        guard let session = context.session else { return }

        let items: [GBTLVItem]
        do {
            items = try GBTLVItem.decode(entriesData)
        } catch {
            log(.warning, "业务", "属性写 TLV 解码失败", "\(error)", peer: context.peer)
            sendResponse(
                opcode: GBOpCode.propertyWriteResponse,
                data: Data([txid, GBBusinessRetCode.failure.rawValue]),
                context: context
            )
            return
        }
        guard !items.isEmpty else {
            log(.warning, "业务", "属性写请求没有属性项", "", peer: context.peer)
            sendResponse(
                opcode: GBOpCode.propertyWriteResponse,
                data: Data([txid, GBBusinessRetCode.failure.rawValue]),
                context: context
            )
            return
        }

        if !session.canControl {
            var failureEntries = Data()
            for item in items {
                failureEntries.append(encodeFailureTLV(tag: item.tag, feedback: GBFeedbackCode.unauthorized.rawValue))
            }
            var response = Data([txid, GBBusinessRetCode.failure.rawValue])
            response.append(failureEntries)
            log(.warning, "业务", "无控制权限，拒绝属性写请求", "TxID \(txid)", peer: context.peer)
            sendResponse(opcode: GBOpCode.propertyWriteResponse, data: response, context: context)
            return
        }

        var failureEntries = Data()
        var successCount = 0
        var failureCount = 0
        var changedProperties: [GBProperty] = []

        func appendFailure(tag: UInt16, feedback: GBFeedbackCode) {
            failureEntries.append(encodeFailureTLV(tag: tag, feedback: feedback.rawValue))
            failureCount += 1
        }

        for item in items {
            guard let property = runtime.property(tag: item.tag) else {
                appendFailure(tag: item.tag, feedback: .propertyNotFound)
                continue
            }
            guard property.isWritable else {
                appendFailure(tag: item.tag, feedback: .propertyNotWritable)
                continue
            }
            let decoded = decodeWireValueStrict(item.value, template: property.definition)
            if let feedback = decoded.feedback {
                appendFailure(tag: item.tag, feedback: feedback)
                continue
            }
            guard let value = decoded.value else {
                appendFailure(tag: item.tag, feedback: .formatError)
                continue
            }
            do {
                try property.setValue(value)
                successCount += 1
                changedProperties.append(property)
            } catch let error as GBInstanceError {
                switch error {
                case .constraintViolation:
                    appendFailure(tag: item.tag, feedback: .valueOutOfRange)
                case .notWritable:
                    appendFailure(tag: item.tag, feedback: .propertyNotWritable)
                default:
                    appendFailure(tag: item.tag, feedback: .formatError)
                }
            } catch {
                appendFailure(tag: item.tag, feedback: .formatError)
            }
        }

        let retCode: GBBusinessRetCode
        if failureCount == 0 {
            retCode = .success
        } else if successCount == 0 {
            retCode = .failure
        } else {
            retCode = .partialSuccess
        }

        var response = Data([txid, retCode.rawValue])
        if failureCount > 0 {
            response.append(failureEntries)
        }
        log(
            .info,
            "业务",
            "回复属性写请求",
            "TxID \(txid)，RetCode \(retCode.rawValue)，成功 \(successCount)，失败 \(failureCount)",
            peer: context.peer
        )
        sendResponse(opcode: GBOpCode.propertyWriteResponse, data: response, context: context)

        if configuration.autoReportChanges {
            for property in changedProperties where property.isNotifiable {
                reportPropertyInternal(property)
            }
        }
        if successCount > 0 {
            notifyStateChanged()
        }
    }

    // MARK: - Action invoke (0x5D / 0x5E / 0x5F)

    func handleActionInvoke(data: Data, context: IncomingContext) {
        guard let txid = data.first else {
            log(.warning, "业务", "方法调用请求缺少 TxID", "", peer: context.peer)
            return
        }
        let payload = Data(data.dropFirst())
        processActionInvoke(txid: txid, payload: payload, context: context)
    }

    func handleTimedActionInvoke(data: Data, context: IncomingContext) {
        guard let txid = data.first else {
            log(.warning, "业务", "定时方法调用请求缺少 TxID", "", peer: context.peer)
            return
        }
        let rest = Data(data.dropFirst())
        guard rest.count >= 4 else {
            log(.warning, "业务", "定时方法调用请求缺少 Validtime", "长度 \(data.count)", peer: context.peer)
            sendResponse(
                opcode: GBOpCode.actionInvokeResponse,
                data: Data([txid, GBBusinessRetCode.failure.rawValue]),
                context: context
            )
            return
        }
        let bytes = [UInt8](rest)
        let validTime = UInt32(bytes[0])
            | (UInt32(bytes[1]) << 8)
            | (UInt32(bytes[2]) << 16)
            | (UInt32(bytes[3]) << 24)
        if let failureCode = timedValidationFailure(validTime: validTime) {
            let retCode = GBBusinessRetCode(rawValue: failureCode) ?? .failure
            log(
                .warning,
                "业务",
                "定时方法调用校验失败",
                "TxID \(txid)，RetCode \(retCode.rawValue)",
                peer: context.peer
            )
            sendResponse(
                opcode: GBOpCode.actionInvokeResponse,
                data: Data([txid, retCode.rawValue]),
                context: context
            )
            return
        }
        let payload = Data(rest.dropFirst(4))
        processActionInvoke(txid: txid, payload: payload, context: context)
    }

    private func timedValidationFailure(validTime: UInt32) -> UInt8? {
        guard let current = currentUTC(at: clock()) else {
            return GBBusinessRetCode.timeNotSynchronized.rawValue
        }
        if current > validTime {
            return GBBusinessRetCode.validTimeExpired.rawValue
        }
        if !configuration.supportsTimedValidation {
            return GBBusinessRetCode.timedValidationUnsupported.rawValue
        }
        return nil
    }

    private func processActionInvoke(txid: UInt8, payload: Data, context: IncomingContext) {
        guard let session = context.session else { return }
        let payloadBytes = [UInt8](payload)
        guard payloadBytes.count >= 2 else {
            log(.warning, "业务", "方法调用请求缺少 CIDAID", "长度 \(payload.count)", peer: context.peer)
            return
        }
        let cid = payloadBytes[0]
        let aid = payloadBytes[1]

        var reader = ByteReader(Data(payloadBytes.dropFirst(2)))
        let length: Int
        let valueData: Data
        do {
            length = try GBVarLength.decode(&reader)
            valueData = try reader.readBytes(length)
            guard reader.isAtEnd else {
                throw GBCodecError.invalidTLV("trailing bytes after action value")
            }
        } catch {
            log(.warning, "业务", "方法调用请求格式错误", "\(error)", peer: context.peer)
            sendActionFailure(txid: txid, cid: cid, aid: aid, feedback: GBFeedbackCode.formatError.rawValue, context: context)
            return
        }

        guard let action = runtime.action(cid: Int(cid), aid: Int(aid)) else {
            log(.warning, "业务", "方法不存在", "CID=\(cid) AID=\(aid)", peer: context.peer)
            sendActionFailure(txid: txid, cid: cid, aid: aid, feedback: GBFeedbackCode.actionNotFound.rawValue, context: context)
            return
        }
        guard session.canControl else {
            log(.warning, "业务", "无控制权限，拒绝方法调用", "CID=\(cid) AID=\(aid)", peer: context.peer)
            sendActionFailure(txid: txid, cid: cid, aid: aid, feedback: GBFeedbackCode.unauthorized.rawValue, context: context)
            return
        }

        let serviceTemplate = runtime.services[Int(cid)]?.template

        let nestedInputs: [(tag: UInt8, value: Data)]
        do {
            nestedInputs = valueData.isEmpty ? [] : try GBTLVItem.decodeNested(valueData)
        } catch {
            log(.warning, "业务", "方法入参 TLV 解码失败", "\(error)", peer: context.peer)
            sendActionFailure(txid: txid, cid: cid, aid: aid, feedback: GBFeedbackCode.formatError.rawValue, context: context)
            return
        }

        var providedByPID: [UInt8: Data] = [:]
        for item in nestedInputs {
            guard providedByPID[item.tag] == nil else {
                log(.warning, "业务", "方法入参 PID 重复", "\(item.tag)", peer: context.peer)
                sendActionFailure(txid: txid, cid: cid, aid: aid, feedback: GBFeedbackCode.formatError.rawValue, context: context)
                return
            }
            providedByPID[item.tag] = item.value
        }

        var declaredPIDs = Set<UInt8>()
        var inputs: [UInt8: GBValue] = [:]
        for argument in action.definition.input {
            guard let template = serviceTemplate?.property(forTypeURN: argument.type) else {
                log(.error, "业务", "方法入参定义缺失", argument.type, peer: context.peer)
                sendActionFailure(txid: txid, cid: cid, aid: aid, feedback: GBFeedbackCode.formatError.rawValue, context: context)
                return
            }
            let pid = UInt8(truncatingIfNeeded: template.iid)
            declaredPIDs.insert(pid)
            guard let raw = providedByPID[pid] else {
                log(.warning, "业务", "方法缺少入参", "PID \(pid)", peer: context.peer)
                sendActionFailure(txid: txid, cid: cid, aid: aid, feedback: GBFeedbackCode.formatError.rawValue, context: context)
                return
            }
            let decoded = decodeWireValueStrict(raw, template: template)
            if let feedback = decoded.feedback {
                log(.warning, "业务", "方法入参非法", "PID \(pid)，反馈 \(feedback.rawValue)", peer: context.peer)
                sendActionFailure(txid: txid, cid: cid, aid: aid, feedback: feedback.rawValue, context: context)
                return
            }
            guard let value = decoded.value else {
                sendActionFailure(txid: txid, cid: cid, aid: aid, feedback: GBFeedbackCode.formatError.rawValue, context: context)
                return
            }
            inputs[pid] = value
        }
        for tag in providedByPID.keys where !declaredPIDs.contains(tag) {
            log(.warning, "业务", "方法包含未声明入参", "PID \(tag)", peer: context.peer)
            sendActionFailure(txid: txid, cid: cid, aid: aid, feedback: GBFeedbackCode.formatError.rawValue, context: context)
            return
        }

        var handlerOutputs: [UInt8: GBValue] = [:]
        if let handler = action.handler {
            do {
                handlerOutputs = try handler(inputs)
            } catch let error as GBInstanceError {
                if case .actionFailed(let code) = error {
                    log(.warning, "业务", "方法执行失败", "CID=\(cid) AID=\(aid)，反馈 \(code)", peer: context.peer)
                    sendActionFailure(txid: txid, cid: cid, aid: aid, feedback: code, context: context)
                } else {
                    log(.warning, "业务", "方法执行失败", "\(error)", peer: context.peer)
                    sendActionFailure(txid: txid, cid: cid, aid: aid, feedback: GBFeedbackCode.formatError.rawValue, context: context)
                }
                return
            } catch {
                log(.warning, "业务", "方法执行异常", "\(error)", peer: context.peer)
                sendActionFailure(txid: txid, cid: cid, aid: aid, feedback: GBFeedbackCode.formatError.rawValue, context: context)
                return
            }
        }

        var nestedOutputs: [(tag: UInt8, value: Data)] = []
        for argument in action.definition.output {
            guard let template = serviceTemplate?.property(forTypeURN: argument.type) else {
                log(.error, "业务", "方法出参定义缺失", argument.type, peer: context.peer)
                sendActionFailure(txid: txid, cid: cid, aid: aid, feedback: GBFeedbackCode.formatError.rawValue, context: context)
                return
            }
            let pid = UInt8(truncatingIfNeeded: template.iid)
            let value: GBValue
            if let provided = handlerOutputs[pid] {
                value = provided
            } else if let runtimeProperty = runtime.property(cid: Int(cid), pid: template.iid) {
                value = runtimeProperty.value.current
            } else {
                value = GBDeviceInstance.defaultValue(for: template)
            }
            guard let encoded = try? GBValueCodec.encode(
                value,
                format: template.parsedFormat,
                scaleByte: template.scaleDecimals
            ) else {
                log(.warning, "业务", "方法出参编码失败", "PID \(pid)", peer: context.peer)
                sendActionFailure(txid: txid, cid: cid, aid: aid, feedback: GBFeedbackCode.formatError.rawValue, context: context)
                return
            }
            nestedOutputs.append((tag: pid, value: encoded))
        }

        if nestedOutputs.isEmpty {
            var response = Data([
                txid,
                GBBusinessRetCode.success.rawValue,
                cid,
                aid,
                0x00
            ])
            response.appendLE(UInt16(0))
            log(.info, "业务", "回复方法调用成功（无出参）", "CID=\(cid) AID=\(aid)", peer: context.peer)
            sendResponse(opcode: GBOpCode.actionInvokeResponse, data: response, context: context)
        } else {
            let nestedData = GBTLVItem.encodeNested(nestedOutputs)
            var response = Data([
                txid,
                GBBusinessRetCode.success.rawValue,
                cid,
                aid
            ])
            if let lengthBytes = try? GBVarLength.encode(nestedData.count) {
                response.append(lengthBytes)
            }
            response.append(nestedData)
            log(.info, "业务", "回复方法调用成功", "CID=\(cid) AID=\(aid)", peer: context.peer)
            sendResponse(opcode: GBOpCode.actionInvokeResponse, data: response, context: context)
        }
    }

    private func sendActionFailure(
        txid: UInt8,
        cid: UInt8,
        aid: UInt8,
        feedback: UInt16,
        context: IncomingContext
    ) {
        var response = Data([
            txid,
            GBBusinessRetCode.failure.rawValue,
            cid,
            aid,
            0x00
        ])
        response.appendLE(feedback)
        sendResponse(opcode: GBOpCode.actionInvokeResponse, data: response, context: context)
    }

    // MARK: - Wire value decoding helpers

    private func decodeWireValueStrict(
        _ raw: Data,
        template: GBPropertyTemplate
    ) -> (value: GBValue?, feedback: GBFeedbackCode?) {
        let format = template.parsedFormat
        let expectedLength: Int?
        switch format {
        case .bool, .uint8, .int8, .bitmask8:
            expectedLength = 1
        case .uint16, .int16, .bitmask16:
            expectedLength = 2
        case .uint32, .int32:
            expectedLength = 4
        case .scaled16:
            expectedLength = 3
        case .scaled32:
            expectedLength = 5
        case .string, .uint8Array:
            expectedLength = nil
        }
        if let expectedLength, raw.count != expectedLength {
            return (nil, .formatError)
        }
        if format == .string, String(data: raw, encoding: .utf8) == nil {
            return (nil, .formatError)
        }
        let value: GBValue
        do {
            value = try GBValueCodec.decode(raw, format: format)
        } catch {
            return (nil, .formatError)
        }
        if format == .string,
           let maxLength = template.maxLength,
           let text = value.stringValue,
           text.utf8.count > maxLength {
            return (nil, .formatError)
        }
        guard template.constraint.validate(value, format: format) else {
            return (nil, .valueOutOfRange)
        }
        return (value, nil)
    }
}
