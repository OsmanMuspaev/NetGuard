import Foundation
import Darwin
import Network
import SystemConfiguration
import NetGuardCore

public enum InterfaceChangeEvent: Sendable, Equatable {
    case added(NetworkInterfaceInfo)
    case removed(interfaceName: String, previousEpoch: RouteEpoch)
    case epochChanged(interfaceName: String, oldEpoch: RouteEpoch, newInterface: NetworkInterfaceInfo)
    case updated(NetworkInterfaceInfo)
}

public protocol InterfaceSnapshotProvider: Sendable {
    func currentInterfaces() -> [NetworkInterfaceInfo]
}

public struct SystemInterfaceSnapshotProvider: InterfaceSnapshotProvider, Sendable {
    public init() {}

    public func currentInterfaces() -> [NetworkInterfaceInfo] {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let firstAddr = ifaddrPtr else {
            return []
        }
        defer { freeifaddrs(ifaddrPtr) }

        struct Builder {
            let name: String
            var index: UInt32
            var flags: UInt32
            var ipv4: [String] = []
            var ipv6: [String] = []
            var mtu: Int = 1500
            var bytesIn: UInt64 = 0
            var bytesOut: UInt64 = 0
        }

        var builders: [String: Builder] = [:]
        var cursor: UnsafeMutablePointer<ifaddrs>? = firstAddr

        while let entry = cursor {
            let name = String(cString: entry.pointee.ifa_name)
            let flags = entry.pointee.ifa_flags
            var builder = builders[name] ?? Builder(
                name: name,
                index: if_nametoindex(name),
                flags: flags
            )
            builder.flags |= flags

            if let addr = entry.pointee.ifa_addr {
                let family = Int32(addr.pointee.sa_family)
                if family == AF_INET {
                    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    if getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                        let ip = decodeCString(host)
                        if !ip.isEmpty && !builder.ipv4.contains(ip) {
                            builder.ipv4.append(ip)
                        }
                    }
                } else if family == AF_INET6 {
                    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    if getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                        let raw = decodeCString(host)
                        let ip = raw.split(separator: "%").first.map(String.init) ?? raw
                        if !ip.isEmpty && !builder.ipv6.contains(ip) {
                            builder.ipv6.append(ip)
                        }
                    }
                } else if family == AF_LINK, let dataPtr = entry.pointee.ifa_data {
                    let ifData = dataPtr.assumingMemoryBound(to: if_data.self).pointee
                    if ifData.ifi_mtu > 0 {
                        builder.mtu = Int(ifData.ifi_mtu)
                    }
                    builder.bytesIn = UInt64(ifData.ifi_ibytes)
                    builder.bytesOut = UInt64(ifData.ifi_obytes)
                }
            }

            builders[name] = builder
            cursor = entry.pointee.ifa_next
        }

        let scDisplayMap = loadSCDisplayNames()

        return builders.values
            .sorted { $0.name < $1.name }
            .map { b in
                let isUp = (b.flags & UInt32(IFF_UP)) != 0
                let isRunning = (b.flags & UInt32(IFF_RUNNING)) != 0
                let isP2P = (b.flags & UInt32(IFF_POINTOPOINT)) != 0
                let type = classifyInterface(name: b.name, scMeta: scDisplayMap[b.name], isP2P: isP2P)
                let displayName = scDisplayMap[b.name]?.displayName ?? defaultDisplayName(for: b.name, type: type)
                let hasRoute = isUp && isRunning && (!b.ipv4.isEmpty || b.ipv6.contains(where: { !$0.hasPrefix("fe80:") }))

                return NetworkInterfaceInfo(
                    name: b.name,
                    displayName: displayName,
                    type: type,
                    index: b.index,
                    isUp: isUp,
                    isRunning: isRunning,
                    isPointToPoint: isP2P,
                    ipv4Addresses: b.ipv4,
                    ipv6Addresses: b.ipv6,
                    mtu: b.mtu,
                    hasRoute: hasRoute,
                    bytesIn: b.bytesIn,
                    bytesOut: b.bytesOut,
                    associatedVPNProviderID: nil,
                    trustStatus: .unverified
                )
            }
    }

    private struct SCInterfaceMeta {
        let displayName: String
        let scType: String
    }

    private func loadSCDisplayNames() -> [String: SCInterfaceMeta] {
        var result: [String: SCInterfaceMeta] = [:]
        guard let interfaces = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] else {
            return result
        }
        for iface in interfaces {
            guard let bsdName = SCNetworkInterfaceGetBSDName(iface) as String? else { continue }
            let display = (SCNetworkInterfaceGetLocalizedDisplayName(iface) as String?) ?? bsdName
            let scType = (SCNetworkInterfaceGetInterfaceType(iface) as String?) ?? ""
            result[bsdName] = SCInterfaceMeta(displayName: display, scType: scType)
        }
        return result
    }

    private func classifyInterface(name: String, scMeta: SCInterfaceMeta?, isP2P: Bool) -> InterfaceType {
        if name == "lo0" { return .loopback }
        if name.hasPrefix("utun") || name.hasPrefix("ppp") || name.hasPrefix("ipsec") || name.hasPrefix("wg") {
            return .vpnTunnel
        }
        if name.hasPrefix("bridge") { return .bridge }
        if name.hasPrefix("awdl") || name.hasPrefix("llw") || name.hasPrefix("anpi") || name.hasPrefix("vmenet") || name.hasPrefix("gif") || name.hasPrefix("stf") || name.hasPrefix("ap") || name.hasPrefix("nan") {
            return .virtual
        }
        if let scType = scMeta?.scType {
            if scType == (kSCNetworkInterfaceTypeIEEE80211 as String) { return .wifi }
            if scType == (kSCNetworkInterfaceTypeEthernet as String) { return .ethernet }
            if scType == (kSCNetworkInterfaceTypeWWAN as String) { return .cellular }
        }
        if name.hasPrefix("en") {
            return name == "en0" ? .wifi : .ethernet
        }
        return isP2P ? .vpnTunnel : .other
    }

    private func defaultDisplayName(for name: String, type: InterfaceType) -> String {
        switch type {
        case .loopback: return "Loopback (\(name))"
        case .vpnTunnel: return "Tunnel (\(name))"
        case .bridge: return "Bridge (\(name))"
        case .wifi: return "Wi-Fi (\(name))"
        case .ethernet: return "Ethernet (\(name))"
        case .virtual: return "Virtual (\(name))"
        case .cellular: return "Cellular (\(name))"
        case .other: return name
        }
    }

    private func decodeCString(_ buffer: [CChar]) -> String {
        let bytes = buffer.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }
}

/// Event-driven network interface manager that tracks RouteEpochs to prevent stale interface reuse.
public actor InterfaceManager {
    private let snapshotProvider: any InterfaceSnapshotProvider
    private var interfacesByName: [String: NetworkInterfaceInfo] = [:]
    private var trustedNames: Set<String> = []
    private var pathMonitor: NWPathMonitor?
    private let monitorQueue = DispatchQueue(label: "com.netguard.interfacemanager", qos: .utility)
    private var continuations: [UUID: AsyncStream<InterfaceChangeEvent>.Continuation] = [:]

    public init(snapshotProvider: any InterfaceSnapshotProvider = SystemInterfaceSnapshotProvider()) {
        self.snapshotProvider = snapshotProvider
    }

    public func startMonitoring() {
        refreshNow()
        guard pathMonitor == nil else { return }
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] _ in
            guard let self else { return }
            Task {
                await self.refreshNow()
            }
        }
        monitor.start(queue: monitorQueue)
        self.pathMonitor = monitor
    }

    public func stopMonitoring() {
        pathMonitor?.cancel()
        pathMonitor = nil
    }

    public func events() -> AsyncStream<InterfaceChangeEvent> {
        let id = UUID()
        return AsyncStream { continuation in
            self.continuations[id] = continuation
            continuation.onTermination = { [weak self] _ in
                Task { await self?.removeContinuation(id: id) }
            }
        }
    }

    private func removeContinuation(id: UUID) {
        continuations.removeValue(forKey: id)
    }

    public func setTrustedInterfaces(_ names: Set<String>) {
        trustedNames = names
        for (name, var info) in interfacesByName {
            info.trustStatus = trustedNames.contains(name) ? .trusted : .unverified
            interfacesByName[name] = info
        }
    }

    @discardableResult
    public func refreshNow() -> [NetworkInterfaceInfo] {
        let latestList = snapshotProvider.currentInterfaces()
        var latestMap: [String: NetworkInterfaceInfo] = [:]
        for var iface in latestList {
            if trustedNames.contains(iface.name) {
                iface.trustStatus = .trusted
            }
            latestMap[iface.name] = iface
        }

        // Detect removals
        for (name, oldInfo) in interfacesByName where latestMap[name] == nil {
            emit(.removed(interfaceName: name, previousEpoch: oldInfo.epoch))
        }

        // Detect additions and epoch changes
        for (name, newInfo) in latestMap {
            if let oldInfo = interfacesByName[name] {
                if !oldInfo.epoch.matchesIdentity(of: newInfo.epoch) {
                    emit(.epochChanged(interfaceName: name, oldEpoch: oldInfo.epoch, newInterface: newInfo))
                } else if oldInfo != newInfo {
                    emit(.updated(newInfo))
                }
            } else {
                emit(.added(newInfo))
            }
        }

        interfacesByName = latestMap
        return latestMap.values.sorted { $0.name < $1.name }
    }

    public func allInterfaces() -> [NetworkInterfaceInfo] {
        if interfacesByName.isEmpty {
            return refreshNow()
        }
        return interfacesByName.values.sorted { $0.name < $1.name }
    }

    public func activeTunnelInterfaces() -> [NetworkInterfaceInfo] {
        allInterfaces().filter { $0.type == .vpnTunnel && $0.isActive && $0.hasNonLinkLocalAddress }
    }

    public func interface(named name: String) -> NetworkInterfaceInfo? {
        interfacesByName[name]
    }

    /// Validates that the interface still exists, is active, and matches the expected RouteEpoch.
    public func verifyEpoch(interfaceName: String, expectedEpochToken: String) throws -> NetworkInterfaceInfo {
        guard let current = interfacesByName[interfaceName] else {
            throw NetGuardError.routeUnavailable(reason: "Interface \(interfaceName) is no longer present")
        }
        guard current.isActive, current.hasRoute else {
            throw NetGuardError.routeUnavailable(reason: "Interface \(interfaceName) is inactive or has no route")
        }
        guard current.epoch.epochToken == expectedEpochToken else {
            throw NetGuardError.staleInterfaceEpoch(
                interfaceName: interfaceName,
                expectedEpoch: expectedEpochToken,
                actualEpoch: current.epoch.epochToken
            )
        }
        return current
    }

    private func emit(_ event: InterfaceChangeEvent) {
        for continuation in continuations.values {
            continuation.yield(event)
        }
    }
}
