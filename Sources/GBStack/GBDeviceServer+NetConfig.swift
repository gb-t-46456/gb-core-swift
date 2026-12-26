import Foundation
import GBTransport

/// Handler for NetConfigReq (0x4F) received over an encrypted BLE/SLE session.
///
/// Return a `GBNetConfigRetCode` raw value (0 accepts the configuration, any
/// other value rejects it). Wi-Fi association/DHCP is asynchronous on real
/// devices: accept synchronously and call `reportNetConfigResult` later with
/// the final StatusCode when `configuration.netconfigStatusReport` is enabled.
public typealias GBNetConfigHandler = (GBNetConfigRequest, GBPeer) -> UInt8

extension GBDeviceServer {
    /// Registers (or clears) the network configuration handler.
    public func setNetConfigHandler(_ handler: GBNetConfigHandler?) {
        performOnQueue {
            netConfigHandler = handler
        }
    }

    /// Handles NetConfigReq (0x4F) inside an encrypted session (§8.10).
    func handleNetConfigRequest(data: Data, context: IncomingContext) {
        guard let session = context.session else { return }
        var retcode = GBNetConfigRetCode.bandUnsupported.rawValue
        if context.peer.bearer == .ip {
            log(.warning, "配网", "会话内收到 NetConfigReq，但当前承载不是 BLE/SLE，拒绝", "", peer: context.peer)
        } else if session.permission != GBStackConstants.aclPermissionAll {
            log(.warning, "配网", "会话权限不足（需要配置权限），拒绝 NetConfigReq", "", peer: context.peer)
        } else {
            do {
                let request = try GBNetConfigRequest.decode(data)
                if let handler = netConfigHandler {
                    retcode = handler(request, context.peer)
                    let detail = "SSID \(request.ssidString)，RetCode \(retcode)"
                    if retcode == GBNetConfigRetCode.success.rawValue {
                        log(.info, "配网", "已接受 NetConfigReq，回复 NetConfigResp", detail, peer: context.peer)
                    } else {
                        log(.warning, "配网", "拒绝 NetConfigReq，回复 NetConfigResp", detail, peer: context.peer)
                    }
                } else {
                    log(.warning, "配网", "未注册配网回调，无法处理 NetConfigReq", request.ssidString, peer: context.peer)
                }
            } catch {
                log(.warning, "配网", "NetConfigReq 格式错误", "长度 \(data.count)", peer: context.peer)
            }
        }
        let statusReport = retcode == GBNetConfigRetCode.success.rawValue && configuration.netconfigStatusReport
        let response = GBNetConfigResponse(retCode: retcode, statusReport: statusReport).encode()
        sendResponse(opcode: GBOpCode.netConfigResponse, data: response, context: context)
    }

    /// Sends a NetConfigResult (0x51) status byte to the most recently active
    /// encrypted non-IP (BLE/SLE) session (§8.10.4).
    @discardableResult
    public func reportNetConfigResult(statusCode: UInt8) -> Bool {
        performOnQueue {
            reportNetConfigResultInternal(statusCode: statusCode)
        }
    }

    /// Convenience overload accepting the typed NetConfig status code.
    @discardableResult
    public func reportNetConfigResult(_ statusCode: GBNetConfigRetCode) -> Bool {
        reportNetConfigResult(statusCode: statusCode.rawValue)
    }

    @discardableResult
    func reportNetConfigResultInternal(statusCode: UInt8) -> Bool {
        var target: SessionState?
        for session in sessions.values {
            guard !session.closed, session.peer.bearer != .ip else { continue }
            if let current = target {
                if session.lastActivity >= current.lastActivity {
                    target = session
                }
            } else {
                target = session
            }
        }
        guard let target else {
            log(.warning, "配网", "无活动的 BLE/SLE 加密会话，无法上报 NetConfigResult")
            return false
        }
        let payload = Data([GBOpCode.netConfigResult, statusCode])
        let ok = sendEncrypted(payload, session: target)
        let detail = "StatusCode \(statusCode)"
        if ok {
            log(.info, "配网", "已上报 NetConfigResult", detail, peer: target.peer)
        } else {
            log(.warning, "配网", "NetConfigResult 发送失败", detail, peer: target.peer)
        }
        return ok
    }
}
