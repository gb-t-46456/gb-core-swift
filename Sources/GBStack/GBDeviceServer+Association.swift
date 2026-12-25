import Foundation
import GBCodec
import GBCrypto
import GBTransport

extension GBDeviceServer {
    // MARK: - Helpers

    func makeRandomBytesExact(_ count: Int) -> Data {
        var data = randomBytes(count)
        if data.count < count {
            data.append(Data(repeating: 0, count: count - data.count))
        } else if data.count > count {
            data = Data(data.prefix(count))
        }
        return data
    }

    func sendAssociationResult(opcode: UInt8, data: Data, context: IncomingContext) {
        _ = sendResponse(opcode: opcode, data: data, context: context)
    }

    func sendAssociationError(opcode: UInt8, _ error: GBAssociationError, context: IncomingContext) {
        _ = sendResponse(opcode: opcode, data: Data([error.rawValue]), context: context)
    }

    func clearPendingAssociation(reason: String) {
        guard pendingAssociation != nil else { return }
        pendingAssociation = nil
        log(.info, "关联", "终止当前配置关联流程", reason)
        notifyStateChanged()
    }

    func registerAssociationFailure(reason: String) {
        guard windowOpen else { return }
        failedAttempts += 1
        let maxAttempts = configuration.effectiveMaxFailedAttempts
        log(.warning, "关联", "关联失败尝试计数", "\(failedAttempts)/\(maxAttempts)：\(reason)")
        if failedAttempts >= maxAttempts {
            pendingAssociation = nil
            windowOpen = false
            windowDeadline = nil
            log(.warning, "关联", "失败尝试达到上限，关闭配置关联窗口", "上限 \(maxAttempts)")
            refreshAdvertisement()
        }
        notifyStateChanged()
    }

    private func lazyExpireWindowIfNeeded(now: TimeInterval) {
        if windowOpen, let deadline = windowDeadline, now >= deadline {
            closeAssociationWindowInternal(auto: true)
        }
    }

    // MARK: - M1 PBKDFParamReq (0x11)

    func handlePBKDFParamReq(data: Data, context: IncomingContext) {
        let now = clock()
        lazyExpireWindowIfNeeded(now: now)

        guard windowOpen else {
            log(.warning, "关联", "配置关联窗口未打开", "", peer: context.peer)
            sendAssociationError(opcode: GBOpCode.pbkdfParamResp, .windowClosed, context: context)
            return
        }

        if let pending = pendingAssociation {
            if !pending.pakeCompleted {
                log(.warning, "关联", "已有 PAKE 会话进行中", pending.phase.rawValue, peer: context.peer)
                sendAssociationError(opcode: GBOpCode.pbkdfParamResp, .assocBusy, context: context)
                return
            }
            // An attested session that has not consumed provisioning may be replaced.
            pendingAssociation = nil
        }

        if failedAttempts >= configuration.effectiveMaxFailedAttempts {
            log(.warning, "关联", "失败尝试次数已达上限", "\(failedAttempts)", peer: context.peer)
            sendAssociationError(opcode: GBOpCode.pbkdfParamResp, .attemptsExceeded, context: context)
            return
        }

        if aclRecords.count >= configuration.maxACLRecords {
            log(.warning, "关联", "ACL 记录已满", "\(aclRecords.count)/\(configuration.maxACLRecords)", peer: context.peer)
            sendAssociationError(opcode: GBOpCode.pbkdfParamResp, .aclFull, context: context)
            return
        }

        guard data.count == 35 else {
            log(.warning, "关联", "PBKDFParamReq 长度错误", "长度 \(data.count)", peer: context.peer)
            sendAssociationError(opcode: GBOpCode.pbkdfParamResp, .paramInvalid, context: context)
            return
        }
        let bytes = [UInt8](data)
        let initRandom = Data(bytes[0..<32])
        let cipherSuite = bytes[32]
        let passcodeSource = bytes[33]
        let hasParams = bytes[34]

        guard cipherSuite == 0 else {
            log(.warning, "关联", "不支持的 CipherSuite", "\(cipherSuite)", peer: context.peer)
            sendAssociationError(opcode: GBOpCode.pbkdfParamResp, .paramInvalid, context: context)
            return
        }
        guard hasParams == 0 || hasParams == 1 else {
            log(.warning, "关联", "非法 HasParams", "\(hasParams)", peer: context.peer)
            sendAssociationError(opcode: GBOpCode.pbkdfParamResp, .paramInvalid, context: context)
            return
        }
        guard configuration.supportedPasscodeSources.contains(passcodeSource) else {
            log(.warning, "关联", "不支持的 PasscodeSource", String(format: "0x%02X", passcodeSource), peer: context.peer)
            sendAssociationError(opcode: GBOpCode.pbkdfParamResp, .paramInvalid, context: context)
            return
        }
        if configuration.isNoOOBDevice {
            guard passcodeSource == GBPasscodeSource.noOOB.rawValue else {
                sendAssociationError(opcode: GBOpCode.pbkdfParamResp, .paramInvalid, context: context)
                return
            }
        } else {
            guard passcodeSource != GBPasscodeSource.noOOB.rawValue else {
                sendAssociationError(opcode: GBOpCode.pbkdfParamResp, .paramInvalid, context: context)
                return
            }
        }

        let salt: Data
        let iterations: Int
        let verifier: GBPAKE.Verifier
        switch passcodeSource {
        case GBPasscodeSource.noOOB.rawValue:
            salt = GBPAKE.noOOBSalt
            iterations = GBPAKE.noOOIterations
            verifier = (try? GBPAKE.noOOBConstantsVerifier()) ?? GBPAKE.noOOBVerifier()
        case GBPasscodeSource.productDynamicPIN.rawValue,
             GBPasscodeSource.configDynamicPIN.rawValue,
             GBPasscodeSource.scanConfigQR.rawValue:
            salt = makeRandomBytesExact(16)
            iterations = 1
            let passcode = configuration.dynamicPasscode ?? configuration.staticPasscode
            verifier = GBPAKE.deriveVerifier(passcode: passcode, salt: salt, iterations: iterations)
        default:
            salt = configuration.normalizedPakeSalt
            iterations = configuration.normalizedPakeIterations
            verifier = GBPAKE.deriveVerifier(
                passcode: configuration.staticPasscode,
                salt: salt,
                iterations: iterations
            )
        }

        let respRandom = makeRandomBytesExact(32)
        var responseData = Data([GBAssociationError.success.rawValue])
        responseData.append(initRandom)
        responseData.append(respRandom)
        if hasParams == 0 {
            responseData.appendLE(UInt32(iterations))
            responseData.append(UInt8(salt.count))
            responseData.append(salt)
        }
        let assocContext = GBPAKE.context(
            pbkdfRequestPayload: data,
            pbkdfResponsePayload: responseData
        )

        pendingAssociation = PendingAssociation(
            peer: context.peer,
            requestPayload: data,
            responsePayload: responseData,
            initRandom: initRandom,
            respRandom: respRandom,
            passcodeSource: passcodeSource,
            hasParams: hasParams,
            salt: salt,
            iterations: iterations,
            verifier: verifier,
            context: assocContext,
            replyDID: context.replyDID,
            createdAt: now,
            pakeDeadline: now + GBStackConstants.pakePhaseTimeout
        )
        cachedAttestResponse = nil
        cachedProvisionResponse = nil
        log(
            .info,
            "关联",
            "收到 PBKDFParamReq，回复 PBKDFParamResp",
            "PasscodeSource 0x\(String(format: "%02X", passcodeSource))，iter \(iterations)，salt \(salt.count) 字节",
            peer: context.peer
        )
        sendAssociationResult(opcode: GBOpCode.pbkdfParamResp, data: responseData, context: context)
        notifyStateChanged()
    }

    // MARK: - M3 Pake1 (0x13)

    func handlePake1(data: Data, context: IncomingContext) {
        guard var pending = pendingAssociation else {
            log(.warning, "关联", "收到 Pake1 但无进行中的 PAKE 会话", "", peer: context.peer)
            return
        }
        guard pending.peer == context.peer, pending.phase == .awaitingPake1, !pending.pakeCompleted else {
            log(.warning, "关联", "Pake1 状态不匹配，忽略", pending.phase.rawValue, peer: context.peer)
            return
        }
        pending.replyDID = context.replyDID

        let pA: Data? = data.count == 33 ? data : nil
        guard let pA else {
            log(.warning, "关联", "Pake1 格式错误", "长度 \(data.count)", peer: context.peer)
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.pake2, .paramInvalid, context: context)
            notifyStateChanged()
            return
        }
        do {
            let point = try P256.decode(pA)
            guard !point.isInfinity, P256.isValidAffine(point) else {
                throw P256Error.invalidPoint("pA invalid")
            }
        } catch {
            log(.warning, "关联", "pA 无效", "\(error)", peer: context.peer)
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.pake2, .paramInvalid, context: context)
            notifyStateChanged()
            return
        }

        let y = makeRandomScalar()
        let round2: GBPAKE.ResponderRound2
        do {
            round2 = try GBPAKE.respond(verifier: pending.verifier, pA: pA, y: y, context: pending.context)
        } catch {
            log(.warning, "关联", "PAKE 响应计算失败", "\(error)", peer: context.peer)
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.pake2, .paramInvalid, context: context)
            notifyStateChanged()
            return
        }

        var responseData = Data([GBAssociationError.success.rawValue])
        responseData.append(round2.pBCompressed)
        responseData.append(round2.cB)
        pending.phase = .awaitingPake3
        pending.pake2Sent = true
        pending.round2 = round2
        pendingAssociation = pending
        log(.info, "关联", "收到 Pake1，回复 Pake2", "", peer: context.peer)
        sendAssociationResult(opcode: GBOpCode.pake2, data: responseData, context: context)
        notifyStateChanged()
    }

    // MARK: - M5 Pake3 (0x15)

    func handlePake3(data: Data, context: IncomingContext) {
        guard var pending = pendingAssociation else {
            log(.warning, "关联", "收到 Pake3 但无进行中的 PAKE 会话", "", peer: context.peer)
            return
        }
        guard pending.peer == context.peer, pending.phase == .awaitingPake3, let round2 = pending.round2 else {
            log(.warning, "关联", "Pake3 状态不匹配，忽略", pending.phase.rawValue, peer: context.peer)
            return
        }
        pending.replyDID = context.replyDID

        let verified: Bool
        if data.count == 32 {
            verified = GBPAKE.verifyProverConfirmation(
                kae: round2.kae,
                pBUncompressed: round2.pBUncompressed,
                cA: data
            )
        } else {
            verified = false
        }
        guard verified else {
            log(.warning, "关联", "Pake3 确认值验证失败", "长度 \(data.count)", peer: context.peer)
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.pakeResult, .pakeConfirmFailed, context: context)
            registerAssociationFailure(reason: "Pake3 确认值验证失败")
            return
        }

        // kae = Ka || Ke. GBPAKE.keyDerivationMaterial uses prefix(16) as IKM,
        // so pass the 16-byte Ke (second half of kae).
        let ke = Data(round2.kae.suffix(16))
        let material = GBPAKE.keyDerivationMaterial(ke: ke)
        pending.i2rKey = material.i2rKey
        pending.r2iKey = material.r2iKey
        pending.attestationChallenge = material.attestationChallenge
        pending.pakeCompleted = true
        pending.phase = .attested
        pendingAssociation = pending
        log(.info, "关联", "PAKE 阶段完成，回复 PakeResult", "", peer: context.peer)
        sendAssociationResult(opcode: GBOpCode.pakeResult, data: Data([GBAssociationError.success.rawValue]), context: context)
        notifyStateChanged()
    }

    func handlePakeTimeout(pending: PendingAssociation) {
        pendingAssociation = nil
        let payload = Data([GBOpCode.pakeResult, GBAssociationError.timeout.rawValue])
        _ = sendPlain(payload: payload, to: pending.peer, didContext: pending.replyDID)
        log(.warning, "关联", "PAKE 阶段超时", "已回复 ERR_TIMEOUT", peer: pending.peer)
        if pending.pake2Sent && !pending.pakeCompleted {
            registerAssociationFailure(reason: "PAKE 阶段超时")
        } else {
            notifyStateChanged()
        }
    }

    // MARK: - M7 AttestReq (0x17)

    func handleAttestReq(data: Data, context: IncomingContext) {
        let now = clock()
        if let cache = cachedAttestResponse,
           cache.peer == context.peer,
           now < cache.expiresAt {
            if cache.request == data {
                log(.debug, "关联", "重发缓存的 AttestResp", "", peer: context.peer)
                sendAssociationResult(opcode: GBOpCode.attestResp, data: cache.response, context: context)
                return
            }
            if pendingAssociation == nil {
                log(.warning, "关联", "重复 AttestReq 内容不同，忽略", "", peer: context.peer)
                return
            }
        }

        guard var pending = pendingAssociation else {
            log(.warning, "关联", "收到 AttestReq 但无已认证 PAKE 会话", "", peer: context.peer)
            return
        }
        guard pending.peer == context.peer, pending.pakeCompleted else {
            log(.warning, "关联", "AttestReq 阶段不匹配，忽略", pending.phase.rawValue, peer: context.peer)
            return
        }
        if pending.attestUsed {
            if pending.lastAttestRequest == data, let cached = pending.lastAttestResponse {
                log(.debug, "关联", "重发缓存的 AttestResp", "", peer: context.peer)
                sendAssociationResult(opcode: GBOpCode.attestResp, data: cached, context: context)
            } else {
                log(.warning, "关联", "AttestReq 已使用过，丢弃不同请求", "", peer: context.peer)
            }
            return
        }
        pending.replyDID = context.replyDID
        guard let i2rKey = pending.i2rKey,
              let r2iKey = pending.r2iKey,
              let challenge = pending.attestationChallenge
        else {
            log(.error, "关联", "PAKE 派生密钥缺失")
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.attestResp, .decryptFailed, context: context)
            notifyStateChanged()
            return
        }

        let nonceReq = Data([0x41]) + Data(repeating: 0, count: 11)
        let opened: Data?
        do {
            opened = try GBCrypto.open(data, key: i2rKey, nonce: nonceReq, aad: Data(), micLength: 8)
        } catch {
            opened = nil
        }
        guard let plaintext = opened, plaintext.count == 17 else {
            log(.warning, "关联", "AttestReq 解密失败或格式错误", "长度 \(data.count)", peer: context.peer)
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.attestResp, .decryptFailed, context: context)
            registerAssociationFailure(reason: "AttestReq 解密失败")
            return
        }
        let bytes = [UInt8](plaintext)
        let nonce = Data(bytes[0..<16])
        let certChainFlag = bytes[16]
        guard certChainFlag & 0xFE == 0 else {
            log(.warning, "关联", "AttestReq CertChainFlag 保留位非零", String(format: "0x%02X", certChainFlag), peer: context.peer)
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.attestResp, .paramInvalid, context: context)
            notifyStateChanged()
            return
        }
        let requestsChain = certChainFlag & 0x01 != 0

        guard let credentials = configuration.credentials else {
            log(.warning, "关联", "本地未配置设备凭证", "", peer: context.peer)
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.attestResp, .certNotFound, context: context)
            notifyStateChanged()
            return
        }
        if requestsChain && credentials.certChainDER.isEmpty {
            log(.warning, "关联", "本地无设备证书链", "", peer: context.peer)
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.attestResp, .certNotFound, context: context)
            notifyStateChanged()
            return
        }

        let signature: Data
        do {
            signature = try credentials.signAttestation(nonce: nonce, attestationChallenge: challenge)
        } catch {
            log(.error, "关联", "设备认证签名失败", "\(error)", peer: context.peer)
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.attestResp, .certInvalid, context: context)
            notifyStateChanged()
            return
        }

        var responsePlain = signature
        if requestsChain {
            let chain = credentials.certChainDER
            responsePlain.append(UInt8(truncatingIfNeeded: chain.count >> 8))
            responsePlain.append(UInt8(truncatingIfNeeded: chain.count))
            responsePlain.append(chain)
        }
        let nonceResp = Data([0x42]) + Data(repeating: 0, count: 11)
        let encrypted: Data
        do {
            encrypted = try GBCrypto.seal(responsePlain, key: r2iKey, nonce: nonceResp, aad: Data(), micLength: 8)
        } catch {
            log(.error, "关联", "AttestResp 加密失败", "\(error)", peer: context.peer)
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.attestResp, .unknown, context: context)
            notifyStateChanged()
            return
        }

        var responseData = Data([GBAssociationError.success.rawValue])
        responseData.append(encrypted)
        pending.attestUsed = true
        pending.lastAttestRequest = data
        pending.lastAttestResponse = responseData
        pendingAssociation = pending
        cachedAttestResponse = CachedAssociationResponse(
            peer: context.peer,
            request: data,
            response: responseData,
            expiresAt: now + GBStackConstants.pakePhaseTimeout
        )
        log(.info, "关联", "收到 AttestReq，回复 AttestResp", requestsChain ? "包含证书链" : "不包含证书链", peer: context.peer)
        sendAssociationResult(opcode: GBOpCode.attestResp, data: responseData, context: context)
        notifyStateChanged()
    }

    // MARK: - M9 ProvisionConfig (0x19)

    func handleProvisionConfig(data: Data, context: IncomingContext) {
        let now = clock()
        if let cache = cachedProvisionResponse,
           cache.peer == context.peer,
           now < cache.expiresAt {
            if cache.request == data {
                log(.debug, "关联", "重发缓存的 ProvisionResult", "", peer: context.peer)
                sendAssociationResult(opcode: GBOpCode.provisionResult, data: cache.response, context: context)
                return
            }
            if pendingAssociation == nil {
                log(.warning, "关联", "重复 ProvisionConfig 内容不同，忽略", "", peer: context.peer)
                return
            }
        }

        guard var pending = pendingAssociation else {
            log(.warning, "关联", "收到 ProvisionConfig 但无已认证 PAKE 会话", "", peer: context.peer)
            return
        }
        guard pending.peer == context.peer, pending.pakeCompleted else {
            log(.warning, "关联", "ProvisionConfig 阶段不匹配，忽略", pending.phase.rawValue, peer: context.peer)
            return
        }
        if pending.provisionUsed {
            if pending.lastProvisionRequest == data, let cached = pending.lastProvisionResponse {
                log(.debug, "关联", "重发缓存的 ProvisionResult", "", peer: context.peer)
                sendAssociationResult(opcode: GBOpCode.provisionResult, data: cached, context: context)
            } else {
                log(.warning, "关联", "ProvisionConfig 已使用过，丢弃不同请求", "", peer: context.peer)
            }
            return
        }
        pending.replyDID = context.replyDID

        guard let round2 = pending.round2 else {
            log(.error, "关联", "PAKE 共享密钥缺失")
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.provisionResult, .decryptFailed, context: context)
            notifyStateChanged()
            return
        }
        let kae = round2.kae
        let keyMaterial = GBCrypto.hkdf(
            ikm: Data(kae.suffix(16)),
            salt: kae,
            info: Data("provision".utf8),
            length: 32
        )
        guard keyMaterial.count == 32 else {
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.provisionResult, .unknown, context: context)
            notifyStateChanged()
            return
        }
        let ltk = Data(keyMaterial.prefix(16))
        let sk = Data(keyMaterial.suffix(16))

        let nonceProv = Data([0x43]) + Data(repeating: 0, count: 11)
        let opened: Data?
        do {
            opened = try GBCrypto.open(data, key: sk, nonce: nonceProv, aad: Data(), micLength: 8)
        } catch {
            opened = nil
        }
        guard let plaintext = opened else {
            log(.warning, "关联", "ProvisionConfig 解密失败", "", peer: context.peer)
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.provisionResult, .decryptFailed, context: context)
            registerAssociationFailure(reason: "ProvisionConfig 解密失败")
            return
        }

        let items: [TLV8Item]
        do {
            items = try TLV8Item.decode(plaintext)
        } catch {
            log(.warning, "关联", "ProvisionConfig TLV8 解析失败", "\(error)", peer: context.peer)
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.provisionResult, .paramInvalid, context: context)
            notifyStateChanged()
            return
        }

        var didValue: Data?
        var utcValue: Data?
        var unitIDValue: Data?
        var unitNameValue: Data?
        for item in items {
            switch item.tag {
            case 0x00:
                if didValue != nil {
                    log(.warning, "关联", "ProvisionConfig DID 重复", "", peer: context.peer)
                    pendingAssociation = nil
                    sendAssociationError(opcode: GBOpCode.provisionResult, .paramInvalid, context: context)
                    notifyStateChanged()
                    return
                }
                didValue = item.value
            case 0x01:
                if utcValue != nil {
                    log(.warning, "关联", "ProvisionConfig UTC 重复", "", peer: context.peer)
                    pendingAssociation = nil
                    sendAssociationError(opcode: GBOpCode.provisionResult, .paramInvalid, context: context)
                    notifyStateChanged()
                    return
                }
                utcValue = item.value
            case 0x02:
                if unitIDValue != nil {
                    log(.warning, "关联", "ProvisionConfig UnitID 重复", "", peer: context.peer)
                    pendingAssociation = nil
                    sendAssociationError(opcode: GBOpCode.provisionResult, .paramInvalid, context: context)
                    notifyStateChanged()
                    return
                }
                unitIDValue = item.value
            case 0x03:
                if unitNameValue != nil {
                    log(.warning, "关联", "ProvisionConfig UnitName 重复", "", peer: context.peer)
                    pendingAssociation = nil
                    sendAssociationError(opcode: GBOpCode.provisionResult, .paramInvalid, context: context)
                    notifyStateChanged()
                    return
                }
                unitNameValue = item.value
            default:
                // 0x04...0xFE reserved and 0xFF vendor custom data are ignored.
                break
            }
        }

        guard let did = didValue, did.count == 11 else {
            log(.warning, "关联", "ProvisionConfig DID 缺失或长度错误", "", peer: context.peer)
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.provisionResult, .paramInvalid, context: context)
            notifyStateChanged()
            return
        }
        guard did == configuration.did else {
            log(.warning, "关联", "ProvisionConfig DID 与设备不匹配", "\(did.hexString)", peer: context.peer)
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.provisionResult, .paramInvalid, context: context)
            notifyStateChanged()
            return
        }
        guard let utcData = utcValue, utcData.count == 4 else {
            log(.warning, "关联", "ProvisionConfig UTC 缺失或长度错误", "", peer: context.peer)
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.provisionResult, .paramInvalid, context: context)
            notifyStateChanged()
            return
        }
        guard let unitID = unitIDValue, unitID.count == 11 else {
            log(.warning, "关联", "ProvisionConfig UnitID 缺失或长度错误", "", peer: context.peer)
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.provisionResult, .paramInvalid, context: context)
            notifyStateChanged()
            return
        }
        var unitName = Data()
        if let nameData = unitNameValue {
            guard nameData.count <= 16, String(data: nameData, encoding: .utf8) != nil else {
                log(.warning, "关联", "ProvisionConfig UnitName 非法", "长度 \(nameData.count)", peer: context.peer)
                pendingAssociation = nil
                sendAssociationError(opcode: GBOpCode.provisionResult, .paramInvalid, context: context)
                notifyStateChanged()
                return
            }
            unitName = nameData
        }
        let utc = UInt32(utcData[utcData.startIndex])
            | (UInt32(utcData[utcData.startIndex + 1]) << 8)
            | (UInt32(utcData[utcData.startIndex + 2]) << 16)
            | (UInt32(utcData[utcData.startIndex + 3]) << 24)

        let ltkID = Data(GBCrypto.sha256(ltk).prefix(4))
        if let index = aclRecords.firstIndex(where: { $0.ltkID == ltkID }) {
            aclRecords[index] = GBACLRecord(
                cfgLTKID: ltkID,
                ltkID: ltkID,
                ltk: ltk,
                permission: GBStackConstants.aclPermissionAll,
                ctrID: GBStackConstants.specialCtrID,
                unitID: unitID,
                unitName: unitName
            )
        } else {
            guard aclRecords.count < configuration.maxACLRecords else {
                log(.warning, "关联", "ACL 记录已满", "", peer: context.peer)
                pendingAssociation = nil
                sendAssociationError(opcode: GBOpCode.provisionResult, .aclFull, context: context)
                notifyStateChanged()
                return
            }
            aclRecords.append(
                GBACLRecord(
                    cfgLTKID: ltkID,
                    ltkID: ltkID,
                    ltk: ltk,
                    permission: GBStackConstants.aclPermissionAll,
                    ctrID: GBStackConstants.specialCtrID,
                    unitID: unitID,
                    unitName: unitName
                )
            )
        }
        if !aclStorage.save(aclRecords) {
            log(.error, "关联", "ACL 持久化保存失败")
        }
        _ = syncUTC(utc, at: now)

        let nonceResult = Data([0x44]) + Data(repeating: 0, count: 11)
        let encryptedLTKID: Data
        do {
            encryptedLTKID = try GBCrypto.seal(ltkID, key: sk, nonce: nonceResult, aad: Data(), micLength: 8)
        } catch {
            log(.error, "关联", "ProvisionResult 加密失败", "\(error)", peer: context.peer)
            pendingAssociation = nil
            sendAssociationError(opcode: GBOpCode.provisionResult, .unknown, context: context)
            notifyStateChanged()
            return
        }
        var responseData = Data([GBAssociationError.success.rawValue])
        responseData.append(encryptedLTKID)

        pending.provisionUsed = true
        pending.lastProvisionRequest = data
        pending.lastProvisionResponse = responseData
        pendingAssociation = pending
        cachedProvisionResponse = CachedAssociationResponse(
            peer: context.peer,
            request: data,
            response: responseData,
            expiresAt: now + GBStackConstants.pakePhaseTimeout
        )
        sendAssociationResult(opcode: GBOpCode.provisionResult, data: responseData, context: context)

        // Association complete: clear pending state and close the window.
        pendingAssociation = nil
        windowOpen = false
        windowDeadline = nil
        failedAttempts = 0
        log(
            .info,
            "关联",
            "配置关联完成",
            "LTK_ID \(ltkID.hexString)，UnitID \(unitID.hexString)，UnitName \(String(data: unitName, encoding: .utf8) ?? "")",
            peer: context.peer
        )
        refreshAdvertisement()
        notifyStateChanged()
    }
}
