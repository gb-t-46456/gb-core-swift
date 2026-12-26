import Foundation
import GBCodec
import GBCrypto
import GBTransport

extension GBDeviceServer {
    // MARK: - Random scalar / session id helpers

    func makeRandomScalar() -> UInt256 {
        for _ in 0..<256 {
            let bytes = randomBytes(32)
            guard bytes.count == 32 else { continue }
            let candidate = UInt256(bigEndian: bytes)
            if !candidate.isZero && candidate < P256.order.modulus {
                return candidate
            }
        }
        return UInt256.one
    }

    func makeUniqueLocalSessionID() -> UInt16 {
        for _ in 0..<256 {
            let bytes = randomBytes(2)
            if bytes.count == 2 {
                let candidate = UInt16(bytes[bytes.startIndex]) | (UInt16(bytes[bytes.startIndex + 1]) << 8)
                if !sessionIDInUse(candidate) { return candidate }
            }
        }
        for value in 0...UInt16.max {
            if !sessionIDInUse(value) { return value }
        }
        return 1
    }

    func sessionIDInUse(_ id: UInt16) -> Bool {
        if sessions[id] != nil { return true }
        if let pending = pendingSession, pending.localSessionID == id { return true }
        return false
    }

    // MARK: - M1 SessionReq (0x46)

    func handleSessionReq(data: Data, context: IncomingContext) {
        let now = clock()
        if let pending = pendingSession, now >= pending.expiresAt {
            removePendingSession(reason: "会话协商超时")
        }

        var reader = ByteReader(data)
        guard let cipherSuite = try? reader.readUInt8(),
              let ltkID = try? reader.readBytes(4),
              let cPubKey = try? reader.readBytes(33),
              let cPubKeyHMAC = try? reader.readBytes(16),
              reader.isAtEnd
        else {
            log(.warning, "会话", "SessionReq 格式错误", "长度 \(data.count)", peer: context.peer)
            sendSessionRspError(.authFailed, context: context)
            return
        }

        guard cipherSuite == 0 else {
            log(.warning, "会话", "不支持的密钥套件", "CipherSuite \(cipherSuite)", peer: context.peer)
            sendSessionRspError(.authFailed, context: context)
            return
        }

        // Busy / duplicate M1 handling.
        if let pending = pendingSession {
            if pending.peer == context.peer && pending.cPubKey == cPubKey {
                log(.debug, "会话", "重发缓存的 SessionRsp", "LTK_ID \(pending.ltkID.hexString)", peer: context.peer)
                sendResponse(opcode: GBOpCode.sessionRsp, data: pending.cachedResponse, context: context)
                return
            }
            log(.warning, "会话", "会话建立繁忙", "", peer: context.peer)
            sendSessionRspError(.busy, context: context)
            return
        }

        guard let record = aclRecords.first(where: { $0.ltkID == ltkID }) else {
            log(.warning, "会话", "LTK_ID 未找到", "LTK_ID \(ltkID.hexString)", peer: context.peer)
            sendSessionRspError(.ltkNotFound, context: context)
            return
        }
        guard record.ltk.count == 16 else {
            log(.error, "会话", "ACL 中 LTK 长度非法", "长度 \(record.ltk.count)", peer: context.peer)
            sendSessionRspError(.ltkNotFound, context: context)
            return
        }

        let authKey = GBCrypto.hkdf(
            ikm: record.ltk,
            salt: Data(),
            info: Data("auth_psk".utf8),
            length: 32
        )
        let computedHMAC = GBCrypto.hmac(key: authKey, message: cPubKey)
        guard computedHMAC.count >= 32 else {
            sendSessionRspError(.authFailed, context: context)
            return
        }
        let expectedHMAC = Data(computedHMAC[16..<32])
        guard constantTimeEqual(expectedHMAC, cPubKeyHMAC) else {
            log(.warning, "会话", "C_PubKey_HMAC 校验失败", "", peer: context.peer)
            sendSessionRspError(.authFailed, context: context)
            return
        }

        let cPoint: P256Point
        do {
            cPoint = try P256.decode(cPubKey)
        } catch {
            log(.warning, "会话", "C_PubKey 解码失败", "\(error)", peer: context.peer)
            sendSessionRspError(.authFailed, context: context)
            return
        }
        guard !cPoint.isInfinity, P256.isValidAffine(cPoint) else {
            log(.warning, "会话", "C_PubKey 无效点", "", peer: context.peer)
            sendSessionRspError(.authFailed, context: context)
            return
        }

        let dPriv = makeRandomScalar()
        let dPoint = P256.publicKey(for: dPriv)
        let dPubCompressed = P256.encodeCompressed(dPoint)
        let secret = P256.sharedSecret(privateScalar: dPriv, publicPoint: cPoint)
        let keyMaterial = GBCrypto.hkdf(
            ikm: secret,
            salt: record.ltk,
            info: Data("session".utf8),
            length: 32
        )
        guard keyMaterial.count == 32 else {
            sendSessionRspError(.unknownFallback, context: context)
            return
        }
        let tk = Data(keyMaterial.prefix(16))
        let sk = Data(keyMaterial.suffix(16))
        let dSessionID = makeUniqueLocalSessionID()

        var finishedPlain = cPubKeyHMAC
        finishedPlain.appendLE(dSessionID)
        let nonceD = Data([0x44]) + Data(repeating: 0, count: 11)
        let dFinished: Data
        do {
            dFinished = try GBCrypto.seal(
                finishedPlain,
                key: tk,
                nonce: nonceD,
                aad: Data(),
                micLength: 8
            )
        } catch {
            log(.error, "会话", "D_Finished 加密失败", "\(error)", peer: context.peer)
            sendSessionRspError(.unknownFallback, context: context)
            return
        }

        var responseData = Data([GBSessionErrorCode.successCode])
        responseData.append(dPubCompressed)
        responseData.append(dFinished)

        pendingSession = PendingSession(
            peer: context.peer,
            ltkID: record.ltkID,
            cfgLTKID: record.cfgLTKID,
            permission: record.permission,
            unitID: record.unitID,
            unitName: record.unitName,
            cPubKey: cPubKey,
            cPubKeyHMAC: cPubKeyHMAC,
            tk: tk,
            sk: sk,
            localSessionID: dSessionID,
            expiresAt: now + GBStackConstants.sessionNegotiationTimeout,
            cachedResponse: responseData
        )
        log(.info, "会话", "收到 SessionReq，回复 SessionRsp", "D_SessionID \(dSessionID)", peer: context.peer)
        sendResponse(opcode: GBOpCode.sessionRsp, data: responseData, context: context)
        notifyStateChanged()
    }

    private func sendSessionRspError(_ code: GBSessionErrorCode, context: IncomingContext) {
        sendResponse(opcode: GBOpCode.sessionRsp, data: Data([code.rawValue]), context: context)
    }

    // MARK: - M3 SessionFinish (0x48)

    func handleSessionFinish(data: Data, context: IncomingContext) {
        let now = clock()
        guard let pending = pendingSession else {
            log(.warning, "会话", "收到 SessionFinish 但无半开会话", "", peer: context.peer)
            return
        }
        guard pending.peer == context.peer else {
            log(.warning, "会话", "SessionFinish 来源与半开会话不一致", "", peer: context.peer)
            return
        }
        if now >= pending.expiresAt {
            removePendingSession(reason: "会话协商超时")
            return
        }
        guard data.count == 30 else {
            log(.warning, "会话", "SessionFinish 长度错误", "长度 \(data.count)", peer: context.peer)
            clearPendingSessionAfterFailure(pending, reason: "SessionFinish 格式错误")
            return
        }

        let nonceC = Data([0x43]) + Data(repeating: 0, count: 11)
        let plaintext: Data
        do {
            guard let opened = try GBCrypto.open(
                data,
                key: pending.tk,
                nonce: nonceC,
                aad: Data(),
                micLength: 8
            ) else {
                log(.warning, "会话", "C_Finished 解密失败", "", peer: context.peer)
                clearPendingSessionAfterFailure(pending, reason: "C_Finished 解密失败")
                return
            }
            plaintext = opened
        } catch {
            log(.warning, "会话", "C_Finished 解密异常", "\(error)", peer: context.peer)
            clearPendingSessionAfterFailure(pending, reason: "C_Finished 解密异常")
            return
        }
        guard plaintext.count == 22 else {
            log(.warning, "会话", "C_Finished 明文长度错误", "长度 \(plaintext.count)", peer: context.peer)
            clearPendingSessionAfterFailure(pending, reason: "C_Finished 明文长度错误")
            return
        }
        var reader = ByteReader(plaintext)
        guard let receivedHMAC = try? reader.readBytes(16),
              let cSessionID = try? reader.readUInt16LE(),
              let utc = try? reader.readUInt32LE(),
              reader.isAtEnd
        else {
            clearPendingSessionAfterFailure(pending, reason: "C_Finished 解析失败")
            return
        }
        guard constantTimeEqual(receivedHMAC, pending.cPubKeyHMAC) else {
            log(.warning, "会话", "C_Finished 中 C_PubKey_HMAC 不匹配", "", peer: context.peer)
            clearPendingSessionAfterFailure(pending, reason: "C_Finished 校验失败")
            return
        }

        let cipher = GBSessionCipher(
            sessionKey: pending.sk,
            localSessionID: pending.localSessionID,
            peerSessionID: cSessionID,
            localDirection: 1,
            micLength: pending.peer.isNonIP ? GBSessionCodec.nonIPMICLength : GBSessionCodec.ipMICLength
        )
        let session = SessionState(
            localSessionID: pending.localSessionID,
            peerSessionID: cSessionID,
            peer: pending.peer,
            ltkID: pending.ltkID,
            permission: pending.permission,
            unitID: pending.unitID,
            unitName: pending.unitName,
            createdAt: now,
            cipher: cipher
        )
        sessions[pending.localSessionID] = session
        pendingSession = nil
        log(
            .info,
            "会话",
            "会话建立成功",
            "本地 SessionID \(pending.localSessionID)，对端 SessionID \(cSessionID)",
            peer: pending.peer
        )
        if pending.permission == GBStackConstants.aclPermissionAll {
            _ = syncUTC(utc, at: now)
        }
        notifyStateChanged()
    }

    private func clearPendingSessionAfterFailure(_ pending: PendingSession, reason: String) {
        if pendingSession?.localSessionID == pending.localSessionID {
            pendingSession = nil
        }
        log(.warning, "会话", "SessionFinish 校验失败，终止半开会话", reason, peer: pending.peer)
        notifyStateChanged()
    }

    // MARK: - Helpers

    func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        var diff: UInt8 = 0
        for index in 0..<a.count {
            diff |= a[index] ^ b[index]
        }
        return diff == 0
    }
}

private extension GBSessionErrorCode {
    static let successCode: UInt8 = 0
    static let unknownFallback: GBSessionErrorCode = .busy
}
