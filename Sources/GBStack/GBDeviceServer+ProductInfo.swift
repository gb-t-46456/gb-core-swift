import Foundation
import GBCodec
import GBCrypto
import GBTransport

extension GBDeviceServer {
    // MARK: - Product info local query (0x0D / 0x0E)

    func handleProductInfoRequest(data: Data, context: IncomingContext) {
        if let session = context.session, !session.canRead {
            log(.warning, "产品信息", "无只读权限，拒绝产品信息查询", "", peer: context.peer)
            sendProductInfoError(.unauthorized, context: context)
            return
        }

        let modelID = configuration.modelID
        guard modelID.count <= 32 else {
            log(.error, "产品信息", "ModelID 长度超过 32 字节", "长度 \(modelID.count)")
            sendProductInfoError(.internalError, context: context)
            return
        }
        let queryBytes = Data(configuration.productInfoQueryID.utf8)
        guard queryBytes.count <= 255 else {
            log(.error, "产品信息", "ProductInfoQueryID 长度超过 255 字节", "长度 \(queryBytes.count)")
            sendProductInfoError(.internalError, context: context)
            return
        }

        var response = Data()
        response.append(GBProductInfoRetCode.success.rawValue)
        response.append(UInt8(modelID.count))
        response.append(modelID)
        response.append(configuration.normalizedCategoryCode)
        response.appendLE(configuration.heartbeatPeriod)
        response.append(configuration.modelStorageType.rawValue)
        response.append(configuration.feature)
        response.append(UInt8(queryBytes.count))
        response.append(queryBytes)

        log(.info, "产品信息", "回复本地产品信息查询", "ModelID \(modelID.hexString)", peer: context.peer)
        sendResponse(opcode: GBOpCode.productInfoResponse, data: response, context: context)
    }

    private func sendProductInfoError(_ code: GBProductInfoRetCode, context: IncomingContext) {
        sendResponse(opcode: GBOpCode.productInfoResponse, data: Data([code.rawValue]), context: context)
    }

    // MARK: - Local model query (0x0F / 0x10)

    func handleLocalModelRequest(data: Data, context: IncomingContext) {
        if let session = context.session, !session.canRead {
            log(.warning, "物模型", "无只读权限，拒绝物模型查询", "", peer: context.peer)
            sendModelQueryError(.unauthorized, context: context)
            return
        }

        guard data.count >= 8 else {
            log(.warning, "物模型", "物模型查询缺少参数", "长度 \(data.count)", peer: context.peer)
            sendModelQueryError(.missingParam, context: context)
            return
        }
        let bytes = [UInt8](data)
        let jobID = UInt32(bytes[0])
            | (UInt32(bytes[1]) << 8)
            | (UInt32(bytes[2]) << 16)
            | (UInt32(bytes[3]) << 24)
        let offsetU32 = UInt32(bytes[4])
            | (UInt32(bytes[5]) << 8)
            | (UInt32(bytes[6]) << 16)
            | (UInt32(bytes[7]) << 24)
        guard jobID != 0 else {
            log(.warning, "物模型", "JobID 为 0，拒绝", "", peer: context.peer)
            sendModelQueryError(.missingParam, context: context)
            return
        }
        guard configuration.modelStorageType == .local || configuration.modelStorageType == .both else {
            log(.warning, "物模型", "物模型存储形式不支持本地查询", "\(configuration.modelStorageType.rawValue)", peer: context.peer)
            sendModelQueryError(.profileStorageMismatch, context: context)
            return
        }
        guard !modelData.isEmpty else {
            log(.warning, "物模型", "本地物模型不存在", "", peer: context.peer)
            sendModelQueryError(.profileNotFound, context: context)
            return
        }
        guard modelData.count <= configuration.maxModelSize else {
            log(.error, "物模型", "物模型超过大小上限", "\(modelData.count) > \(configuration.maxModelSize)")
            sendModelQueryError(.internalError, context: context)
            return
        }

        let total = modelData.count
        let offset = Int(offsetU32)
        guard offset < total else {
            log(.warning, "物模型", "Offset 超出物模型范围", "Offset \(offset)，TotalSize \(total)", peer: context.peer)
            sendModelQueryError(.profileOffsetError, context: context)
            return
        }

        let peerCtx = peerContext(for: context.peer)
        let transfer: ModelTransfer
        if offset == 0 {
            transfer = ModelTransfer(
                jobID: jobID,
                data: modelData,
                sha256: GBCrypto.sha256(modelData),
                sentStarts: []
            )
        } else if let active = peerCtx.modelTransfer {
            guard active.jobID == jobID else {
                log(.warning, "物模型", "续传 JobID 与当前传输不一致", "", peer: context.peer)
                sendModelQueryError(.profileOffsetError, context: context)
                return
            }
            guard active.data.count == total, active.sentStarts.contains(offset) else {
                log(.warning, "物模型", "Offset 不是已发送分段起点", "Offset \(offset)", peer: context.peer)
                sendModelQueryError(.profileOffsetError, context: context)
                return
            }
            transfer = active
        } else {
            log(.warning, "物模型", "无进行中的传输，Offset 非 0", "Offset \(offset)", peer: context.peer)
            sendModelQueryError(.profileOffsetError, context: context)
            return
        }

        var working = transfer
        let transportSnapshot = peerCtx.transport.snapshot
        let peerLimit = min(Int(transportSnapshot.peerMaxRxBuf), 65535)
        let didOverhead = (context.replyDID.hasSrcDID ? GBSessionCodec.didLength : 0)
            + (context.replyDID.hasDstDID ? GBSessionCodec.didLength : 0)
        let sessionOverhead = (context.encrypted ? 15 : 1) + didOverhead

        var current = offset
        while current < total {
            let isFirst = current == 0
            let businessOverhead = 1 + 1 + (isFirst ? 33 : 0) + 14
            let maxData = max(1, peerLimit - sessionOverhead - businessOverhead)
            let segLen = min(maxData, total - current)
            let segData = Data(working.data[current..<(current + segLen)])

            var body = Data([GBModelQueryRetCode.success.rawValue])
            if isFirst {
                body.append(configuration.modelStorageType.rawValue)
                body.append(working.sha256)
            }
            body.appendLE(jobID)
            body.appendLE(UInt32(total))
            body.appendLE(UInt32(current))
            body.appendLE(UInt16(segLen))
            body.append(segData)

            let sent = sendResponse(opcode: GBOpCode.localModelResponse, data: body, context: context)
            guard sent else {
                log(.error, "物模型", "物模型分段发送失败", "Offset \(current)", peer: context.peer)
                break
            }
            working.sentStarts.insert(current)
            current += segLen
        }
        peerCtx.modelTransfer = working
        log(
            .info,
            "物模型",
            "发送物模型分段",
            "JobID \(jobID)，起始 Offset \(offset)，TotalSize \(total)，已发送至 \(current)",
            peer: context.peer
        )
    }

    private func sendModelQueryError(_ code: GBModelQueryRetCode, context: IncomingContext) {
        sendResponse(opcode: GBOpCode.localModelResponse, data: Data([code.rawValue]), context: context)
    }
}
