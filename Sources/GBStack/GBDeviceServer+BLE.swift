import Foundation
import GBTransport

extension GBDeviceServer {
    /// Feeds one complete transport frame received from a BLE central over
    /// the GATT write/notify characteristic (0xFFF2 / 0xFFF1) into the device
    /// stack. `attMTU` is the negotiated ATT MTU; the application MSS is
    /// `max(23, attMTU) - 7` (Part 1 §7.1.5 table 7-1-13).
    public func handleBLEFrame(connHandle: UInt16, attMTU: UInt16, data: Data) {
        performOnQueue {
            handleBLEFrameInternal(connHandle: connHandle, attMTU: attMTU, data: data)
        }
    }

    func handleBLEFrameInternal(connHandle: UInt16, attMTU: UInt16, data: Data) {
        guard !data.isEmpty else { return }
        let peer = GBPeer(bleConnHandle: connHandle)
        let frame: GBTransportFrame
        do {
            frame = try GBTransportFrame.decode(data)
        } catch {
            log(.debug, "传输", "丢弃无法解析的 BLE 传输帧", "\(error)", peer: peer)
            return
        }
        let context = peerContext(for: peer)
        let effectiveMTU = GBStackConstants.bleEffectiveAttMTU(attMTU)
        let mss = GBStackConstants.bleMSS(forAttMTU: attMTU)
        if context.transport.configuration.mss != mss {
            log(.debug, "传输", "更新 BLE 传输 MSS", "ATT_MTU \(effectiveMTU) -> MSS \(mss)", peer: peer)
            context.transport.setMSS(mss)
        }
        context.transport.receive(frame)
    }

    /// Notifies the device stack that a BLE connection closed: active
    /// sessions, pending session/association state and cached association
    /// responses for the peer are discarded (§8.10.4 status-report and
    /// disconnect semantics).
    public func bleDisconnected(connHandle: UInt16) {
        performOnQueue {
            bleDisconnectedInternal(connHandle: connHandle)
        }
    }

    func bleDisconnectedInternal(connHandle: UInt16) {
        let peer = GBPeer(bleConnHandle: connHandle)
        var needsNotify = false
        for session in Array(sessions.values) where session.peer == peer {
            removeSession(session, reason: "BLE 连接断开")
        }
        if let pending = pendingSession, pending.peer == peer {
            removePendingSession(reason: "BLE 连接断开")
            needsNotify = true
        }
        if let pending = pendingAssociation, pending.peer == peer {
            pendingAssociation = nil
            log(.info, "关联", "BLE 连接断开，终止当前配置关联流程", "", peer: peer)
            needsNotify = true
        }
        if let cached = cachedAttestResponse, cached.peer == peer {
            cachedAttestResponse = nil
        }
        if let cached = cachedProvisionResponse, cached.peer == peer {
            cachedProvisionResponse = nil
        }
        if peers.removeValue(forKey: peer) != nil {
            needsNotify = true
        }
        if needsNotify {
            notifyStateChanged()
        }
    }
}
