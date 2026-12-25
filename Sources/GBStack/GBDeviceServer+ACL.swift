import Foundation
import GBCodec
import GBTransport

extension GBDeviceServer {
    // MARK: - AssocQuery (0x21 / 0x22)

    func handleAssocQuery(data: Data, context: IncomingContext) {
        guard let session = context.session else { return }
        guard data.count == 1, let mode = data.first else {
            log(.warning, "ACL", "AssocQuery 格式错误", "长度 \(data.count)", peer: context.peer)
            return
        }
        guard mode == 0x01 || mode == 0x02 else {
            log(.warning, "ACL", "AssocQuery 查询模式非法", "mode \(mode)", peer: context.peer)
            return
        }
        guard session.canConfigure else {
            log(.warning, "ACL", "无 ALL 权限的会话执行 AssocQuery，拒绝", "", peer: context.peer)
            let response = Data([UInt8(0)])
            sendResponse(opcode: GBOpCode.assocQueryResponse, data: response, context: context)
            return
        }

        let count = min(aclRecords.count, 255)
        var response = Data([UInt8(count)])
        for record in aclRecords.prefix(count) {
            if mode == 0x01 {
                response.append(record.ltkID)
            } else {
                response.append(record.cfgLTKID)
                response.append(record.ltkID)
                response.append(record.permission)
                var ctr = Data(record.ctrID.prefix(8))
                if ctr.count < 8 { ctr.append(Data(repeating: 0, count: 8 - ctr.count)) }
                response.append(ctr)
                var unit = Data(record.unitID.prefix(11))
                if unit.count < 11 { unit.append(Data(repeating: 0, count: 11 - unit.count)) }
                response.append(unit)
                response.append(record.unitNameFixed16)
            }
        }
        log(.info, "ACL", "回复关联记录查询", "模式 \(mode)，\(count) 条", peer: context.peer)
        sendResponse(opcode: GBOpCode.assocQueryResponse, data: response, context: context)
    }

    // MARK: - AssocDelete (0x23 / 0x24 / 0x25)

    func handleAssocDelete(data: Data, context: IncomingContext) {
        guard let deletingSession = context.session else { return }
        guard let first = data.first else {
            log(.warning, "ACL", "AssocDelete 请求为空", "", peer: context.peer)
            return
        }
        let num = Int(first)
        guard num >= 1, data.count == 1 + num * 4 else {
            log(.warning, "ACL", "AssocDelete 请求格式错误", "NUM \(num)，长度 \(data.count)", peer: context.peer)
            return
        }

        let bytes = [UInt8](data)
        var requestedIDs: [Data] = []
        requestedIDs.reserveCapacity(num)
        for index in 0..<num {
            let start = 1 + index * 4
            requestedIDs.append(Data(bytes[start..<(start + 4)]))
        }

        guard deletingSession.canConfigure else {
            log(.warning, "ACL", "无 ALL 权限的会话执行 AssocDelete，拒绝", "", peer: context.peer)
            var response = Data([UInt8(num)])
            for id in requestedIDs {
                response.append(id)
                response.append(1)
            }
            sendResponse(opcode: GBOpCode.assocDeleteResponse, data: response, context: context)
            return
        }

        var results: [(id: Data, code: UInt8)] = []
        var deletedIDs: [Data] = []
        for id in requestedIDs {
            if let index = aclRecords.firstIndex(where: { $0.ltkID == id }) {
                aclRecords.remove(at: index)
                results.append((id, 0))
                deletedIDs.append(id)
            } else {
                results.append((id, 1))
            }
        }

        if !deletedIDs.isEmpty {
            if !aclStorage.save(aclRecords) {
                log(.error, "ACL", "ACL 持久化保存失败")
            }
        }

        // M4 response is sent before M5 notifications.
        var response = Data([UInt8(results.count)])
        for result in results {
            response.append(result.id)
            response.append(result.code)
        }
        sendResponse(opcode: GBOpCode.assocDeleteResponse, data: response, context: context)
        if !results.isEmpty {
            log(
                .info,
                "ACL",
                "处理关联记录删除请求",
                "成功 \(deletedIDs.count)/\(results.count)",
                peer: context.peer
            )
        }

        // Notify each deleted LTK's active sessions and clear them immediately.
        if !deletedIDs.isEmpty {
            let deletingUnitID = fixedBytes(deletingSession.unitID, length: 11)
            let deletingUnitName = fixedBytes(deletingSession.unitName, length: 16)
            for deletedID in deletedIDs {
                let targets = sessions.values.filter { $0.ltkID == deletedID && !$0.closed }
                for target in targets {
                    let notifyPayload = Data([GBOpCode.assocDeleteNotify]) + deletingUnitID + deletingUnitName
                    _ = sendEncrypted(notifyPayload, session: target, unreliableOnly: true)
                    removeSession(target, reason: "关联记录已删除 LTK_ID \(deletedID.hexString)")
                }
            }
        }

        if !deletedIDs.isEmpty && aclRecords.isEmpty {
            log(.warning, "ACL", "最后一条关联记录已删除，恢复出厂设置")
            performFactoryReset(openWindow: configuration.associationWindowInitiallyOpen)
        } else if !deletedIDs.isEmpty {
            notifyStateChanged()
        }
    }

    private func fixedBytes(_ data: Data, length: Int) -> Data {
        var out = Data(data.prefix(length))
        if out.count < length {
            out.append(Data(repeating: 0, count: length - out.count))
        }
        return out
    }
}
