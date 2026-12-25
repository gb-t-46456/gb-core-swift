import Foundation
import dnssd

/// Publishes GB DNS-SD records through the system mDNS responder.
public final class GBMDNSAdvertiser {

    public enum RegistrationError: Error, CustomStringConvertible {
        case startFailed(code: Int32)
        case alreadyRegistered(String)
        case invalidTXT

        public var description: String {
            switch self {
            case let .startFailed(code):
                return "mDNS 注册失败（DNSServiceErrorType=\(code)）"
            case let .alreadyRegistered(name):
                return "服务已注册：\(name)"
            case .invalidTXT:
                return "TXT 记录超过 65535 字节"
            }
        }
    }

    final class Registration {
        var ref: DNSServiceRef?
        var box: Unmanaged<AdvertiserBox>?
        let name: String
        let type: String
        var registeredName: String?
        var lastError: Int32 = 0

        init(name: String, type: String) {
            self.name = name
            self.type = type
        }
    }

    public var onRegistrationError: ((_ name: String, _ code: Int32) -> Void)?

    private let queue: DispatchQueue
    private let lock = NSLock()
    private var registrations: [Registration] = []

    public init(queue: DispatchQueue = DispatchQueue(label: "io.openxiot.gb.mdns")) {
        self.queue = queue
    }

    @discardableResult
    public func advertise(_ record: GBUnassociatedAdvertisement) throws -> String {
        try register(
            name: record.instanceName,
            registerType: GBUnassociatedAdvertisement.serviceType,
            port: record.port,
            txt: record.txtRecord
        )
    }

    @discardableResult
    public func advertiseAssociated(_ record: GBAssociatedAdvertisement) throws -> String {
        try register(
            name: record.instanceName,
            registerType: GBAssociatedAdvertisement.serviceType,
            port: record.port,
            txt: record.txtRecord
        )
    }

    /// Withdraws registrations matching an instance name.
    public func stop(name: String) {
        lock.lock()
        let matches = registrations.filter { $0.name == name }
        registrations.removeAll { $0.name == name }
        lock.unlock()
        for registration in matches {
            unregister(registration)
        }
    }

    /// Withdraws registrations of one service type.
    public func stop(type: String) {
        lock.lock()
        let matches = registrations.filter { $0.type == type }
        registrations.removeAll { $0.type == type }
        lock.unlock()
        for registration in matches {
            unregister(registration)
        }
    }

    public func stopAll() {
        lock.lock()
        let live = registrations
        registrations.removeAll()
        lock.unlock()
        for registration in live {
            unregister(registration)
        }
    }

    public var advertisedNames: [String] {
        lock.lock()
        defer { lock.unlock() }
        return registrations.map { $0.registeredName ?? $0.name }
    }

    // MARK: - Registration

    private func register(
        name: String,
        registerType: String,
        port: UInt16,
        txt: GBDNSTXTRecord
    ) throws -> String {
        let txtData = txt.encoded()
        guard txtData.count <= Int(UInt16.max) else {
            throw RegistrationError.invalidTXT
        }

        lock.lock()
        let duplicate = registrations.contains { $0.name == name && $0.type == registerType }
        lock.unlock()
        if duplicate {
            throw RegistrationError.alreadyRegistered(name)
        }

        let registration = Registration(name: name, type: registerType)
        let box = Unmanaged.passRetained(AdvertiserBox(self, registration))

        var ref: DNSServiceRef?
        let error: DNSServiceErrorType = name.withCString { cName in
            registerType.withCString { cType in
                "local.".withCString { cDomain in
                    txtData.withUnsafeBytes { raw -> DNSServiceErrorType in
                        DNSServiceRegister(
                            &ref,
                            0,
                            0,
                            cName,
                            cType,
                            cDomain,
                            nil,
                            port.bigEndian,
                            UInt16(txtData.count),
                            raw.baseAddress,
                            gbMDNSRegisterCallback,
                            box.toOpaque()
                        )
                    }
                }
            }
        }

        guard error == kDNSServiceErr_NoError, let ref else {
            box.release()
            throw RegistrationError.startFailed(code: Int32(error))
        }

        registration.ref = ref
        registration.box = box
        _ = DNSServiceSetDispatchQueue(ref, queue)
        lock.lock()
        registrations.append(registration)
        lock.unlock()
        return name
    }

    private func unregister(_ registration: Registration) {
        if let ref = registration.ref {
            registration.ref = nil
            DNSServiceRefDeallocate(ref)
        }
        if let box = registration.box {
            registration.box = nil
            box.release()
        }
    }

    func handleRegistration(_ registration: Registration, errorCode: Int32, name: String?) {
        registration.lastError = errorCode
        if errorCode == Int32(kDNSServiceErr_NoError) {
            registration.registeredName = name
        } else {
            onRegistrationError?(registration.name, errorCode)
        }
    }
}

final class AdvertiserBox {
    weak var advertiser: GBMDNSAdvertiser?
    let registration: GBMDNSAdvertiser.Registration

    init(_ advertiser: GBMDNSAdvertiser, _ registration: GBMDNSAdvertiser.Registration) {
        self.advertiser = advertiser
        self.registration = registration
    }
}

private func gbMDNSRegisterCallback(
    _ sdRef: DNSServiceRef?,
    _ flags: DNSServiceFlags,
    _ errorCode: DNSServiceErrorType,
    _ name: UnsafePointer<CChar>?,
    _ regtype: UnsafePointer<CChar>?,
    _ domain: UnsafePointer<CChar>?,
    _ context: UnsafeMutableRawPointer?
) {
    guard let context else { return }
    let box = Unmanaged<AdvertiserBox>.fromOpaque(context).takeUnretainedValue()
    let resolvedName = name.map { String(cString: $0) }
    box.advertiser?.handleRegistration(
        box.registration,
        errorCode: Int32(errorCode),
        name: resolvedName
    )
}
